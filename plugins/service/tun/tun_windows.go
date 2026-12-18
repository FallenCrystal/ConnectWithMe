//go:build windows

package tun

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wintunRingCapacity = 0x400000 // 4 MiB ring buffer (power of 2 within Wintun bounds)
	defaultWintunName  = "ConnectWithMe"
	wintunTunnelType   = "ConnectWithMe"
)

type wintunAPI struct {
	dll                *syscall.LazyDLL
	createAdapter      *syscall.LazyProc
	closeAdapter       *syscall.LazyProc
	getAdapterLUID     *syscall.LazyProc
	startSession       *syscall.LazyProc
	endSession         *syscall.LazyProc
	getReadWaitEvent   *syscall.LazyProc
	receivePacket      *syscall.LazyProc
	releaseReceivePkt  *syscall.LazyProc
	allocateSendPacket *syscall.LazyProc
	sendPacket         *syscall.LazyProc
}

func loadWintunAPI(dllPath string) (*wintunAPI, error) {
	if strings.TrimSpace(dllPath) == "" {
		dllPath = "wintun.dll"
	}
	dll := syscall.NewLazyDLL(dllPath)
	if err := dll.Load(); err != nil {
		return nil, fmt.Errorf("load %s: %w", dllPath, err)
	}
	api := &wintunAPI{
		dll:                dll,
		createAdapter:      dll.NewProc("WintunCreateAdapter"),
		closeAdapter:       dll.NewProc("WintunCloseAdapter"),
		getAdapterLUID:     dll.NewProc("WintunGetAdapterLUID"),
		startSession:       dll.NewProc("WintunStartSession"),
		endSession:         dll.NewProc("WintunEndSession"),
		getReadWaitEvent:   dll.NewProc("WintunGetReadWaitEvent"),
		receivePacket:      dll.NewProc("WintunReceivePacket"),
		releaseReceivePkt:  dll.NewProc("WintunReleaseReceivePacket"),
		allocateSendPacket: dll.NewProc("WintunAllocateSendPacket"),
		sendPacket:         dll.NewProc("WintunSendPacket"),
	}
	procs := []*syscall.LazyProc{
		api.createAdapter,
		api.closeAdapter,
		api.getAdapterLUID,
		api.startSession,
		api.endSession,
		api.getReadWaitEvent,
		api.receivePacket,
		api.releaseReceivePkt,
		api.allocateSendPacket,
		api.sendPacket,
	}
	for _, p := range procs {
		if err := p.Find(); err != nil {
			return nil, fmt.Errorf("wintun missing symbol %s: %w", p.Name, err)
		}
	}
	return api, nil
}

type windowsTUN struct {
	api        *wintunAPI
	name       string
	mtu        int
	ioMu       sync.RWMutex // RLock held by ReadPacket/WritePacket; Lock held by Close before freeing native handles
	writeMu    sync.Mutex   // Serializes WintunAllocateSendPacket/WintunSendPacket ring access
	adapter    uintptr
	session    uintptr
	readEvent  windows.Handle
	closeEvent windows.Handle
	closed     atomic.Bool
	once       sync.Once
}

// OpenSystemTUN opens a pure-Go Windows TUN adapter by dynamically loading wintun.dll via syscall.NewLazyDLL.
func OpenSystemTUN(opts DeviceOptions) (TUNDevice, error) {
	if opts.MTU <= 0 {
		opts.MTU = defaultMTU
	}
	ifName := strings.TrimSpace(opts.Name)
	if ifName == "" {
		ifName = defaultWintunName
	}

	api, err := loadWintunAPI(opts.WintunDLL)
	if err != nil {
		return nil, err
	}

	namePtr, err := windows.UTF16PtrFromString(ifName)
	if err != nil {
		return nil, fmt.Errorf("encode adapter name: %w", err)
	}
	typePtr, err := windows.UTF16PtrFromString(wintunTunnelType)
	if err != nil {
		return nil, fmt.Errorf("encode tunnel type: %w", err)
	}

	adapter, _, callErr := api.createAdapter.Call(
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(unsafe.Pointer(typePtr)),
		0,
	)
	if adapter == 0 {
		return nil, fmt.Errorf("WintunCreateAdapter(%q): %w", ifName, callErr)
	}

	session, _, callErr := api.startSession.Call(adapter, uintptr(wintunRingCapacity))
	if session == 0 {
		_, _, _ = api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("WintunStartSession: %w", callErr)
	}

	readEventRaw, _, _ := api.getReadWaitEvent.Call(session)
	if readEventRaw == 0 {
		_, _, _ = api.endSession.Call(session)
		_, _, _ = api.closeAdapter.Call(adapter)
		return nil, errors.New("WintunGetReadWaitEvent returned null handle")
	}

	closeEvent, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_, _, _ = api.endSession.Call(session)
		_, _, _ = api.closeAdapter.Call(adapter)
		return nil, fmt.Errorf("CreateEvent: %w", err)
	}

	dev := &windowsTUN{
		api:        api,
		name:       ifName,
		mtu:        opts.MTU,
		adapter:    adapter,
		session:    session,
		readEvent:  windows.Handle(readEventRaw),
		closeEvent: closeEvent,
	}

	if opts.AutoSetup {
		if err := setupWindowsInterface(ifName, opts.MTU, opts.LocalCIDRs, opts.Routes); err != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("configure windows wintun %s: %w", ifName, err)
		}
	}

	return dev, nil
}

func (d *windowsTUN) Name() string { return d.name }
func (d *windowsTUN) MTU() int     { return d.mtu }

// wintunSlice turns a native Wintun ring-buffer pointer returned from Win32 syscall into a byte slice.
// Note: Wintun memory lives outside the Go heap and remains pinned until ReleaseReceivePacket/SendPacket.
func wintunSlice(addr uintptr, size uint32) []byte {
	if addr == 0 || size == 0 {
		return nil
	}
	// Convert via pointer indirection to obtain a non-Go-heap byte slice safely for pure-Go DLL interop.
	var p unsafe.Pointer
	*(*uintptr)(unsafe.Pointer(&p)) = addr
	return unsafe.Slice((*byte)(p), int(size))
}

func (d *windowsTUN) ReadPacket(buf []byte) (int, error) {
	d.ioMu.RLock()
	defer d.ioMu.RUnlock()

	if d.closed.Load() || d.session == 0 {
		return 0, io.EOF
	}
	handles := []windows.Handle{d.readEvent, d.closeEvent}
	for {
		if d.closed.Load() {
			return 0, io.EOF
		}
		var pktSize uint32
		pktPtr, _, callErr := d.api.receivePacket.Call(
			d.session,
			uintptr(unsafe.Pointer(&pktSize)),
		)
		if pktPtr != 0 {
			src := wintunSlice(pktPtr, pktSize)
			n := copy(buf, src)
			_, _, _ = d.api.releaseReceivePkt.Call(d.session, pktPtr)
			if int(pktSize) > len(buf) {
				return n, io.ErrShortBuffer
			}
			return n, nil
		}
		if errno, ok := callErr.(syscall.Errno); ok && errno == windows.ERROR_NO_MORE_ITEMS {
			waitRes, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if err != nil {
				return 0, err
			}
			if waitRes == windows.WAIT_OBJECT_0+1 || d.closed.Load() {
				return 0, io.EOF
			}
			continue
		}
		return 0, fmt.Errorf("WintunReceivePacket: %w", callErr)
	}
}

func (d *windowsTUN) WritePacket(pkt []byte) (int, error) {
	d.ioMu.RLock()
	defer d.ioMu.RUnlock()

	if d.closed.Load() || d.session == 0 {
		return 0, io.ErrClosedPipe
	}
	if len(pkt) == 0 {
		return 0, errors.New("empty IP packet")
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	if d.closed.Load() || d.session == 0 {
		return 0, io.ErrClosedPipe
	}
	pktPtr, _, callErr := d.api.allocateSendPacket.Call(d.session, uintptr(uint32(len(pkt))))
	if pktPtr == 0 {
		return 0, fmt.Errorf("WintunAllocateSendPacket: %w", callErr)
	}
	dst := wintunSlice(pktPtr, uint32(len(pkt)))
	copy(dst, pkt)
	_, _, _ = d.api.sendPacket.Call(d.session, pktPtr)
	return len(pkt), nil
}

func (d *windowsTUN) Close() error {
	d.once.Do(func() {
		// Signal closure and wake any blocked ReadPacket before taking exclusive ioMu.
		// d.closeEvent remains valid until ioMu.Lock() succeeds below.
		d.closed.Store(true)
		if d.closeEvent != 0 {
			_ = windows.SetEvent(d.closeEvent)
		}

		// Wait for all in-flight ReadPacket/WritePacket calls to exit before releasing native Wintun handles.
		d.ioMu.Lock()
		defer d.ioMu.Unlock()

		if d.session != 0 {
			_, _, _ = d.api.endSession.Call(d.session)
			d.session = 0
		}
		if d.adapter != 0 {
			_, _, _ = d.api.closeAdapter.Call(d.adapter)
			d.adapter = 0
		}
		if d.closeEvent != 0 {
			_ = windows.CloseHandle(d.closeEvent)
			d.closeEvent = 0
		}
	})
	return nil
}

func setupWindowsInterface(ifName string, mtu int, localCIDRs, routes []netip.Prefix) error {
	// Set MTU for IPv4/IPv6 subinterfaces.
	_ = exec.Command("netsh", "interface", "ipv4", "set", "subinterface", ifName, "mtu="+strconv.Itoa(mtu), "store=active").Run()
	_ = exec.Command("netsh", "interface", "ipv6", "set", "subinterface", ifName, "mtu="+strconv.Itoa(mtu), "store=active").Run()

	firstV4 := true
	for _, cidr := range localCIDRs {
		if !cidr.IsValid() {
			continue
		}
		addr := cidr.Addr().Unmap()
		if addr.Is4() {
			mask := ipv4MaskString(cidr.Bits())
			var cmd *exec.Cmd
			if firstV4 {
				cmd = exec.Command("netsh", "interface", "ipv4", "set", "address", "name="+ifName, "source=static", "address="+addr.String(), "mask="+mask, "store=active")
				firstV4 = false
			} else {
				cmd = exec.Command("netsh", "interface", "ipv4", "add", "address", "name="+ifName, "address="+addr.String(), "mask="+mask, "store=active")
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("netsh ipv4 address %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
			}
		} else {
			cmd := exec.Command("netsh", "interface", "ipv6", "add", "address", "interface="+ifName, "address="+cidr.String(), "store=active")
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("netsh ipv6 address %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
			}
		}
	}

	for _, route := range routes {
		if !route.IsValid() {
			continue
		}
		masked := route.Masked()
		if masked.Addr().Is4() {
			_ = exec.Command("netsh", "interface", "ipv4", "add", "route", "prefix="+masked.String(), "interface="+ifName, "store=active").Run()
		} else {
			_ = exec.Command("netsh", "interface", "ipv6", "add", "route", "prefix="+masked.String(), "interface="+ifName, "store=active").Run()
		}
	}
	return nil
}

func ipv4MaskString(bits int) string {
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << uint(32-bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}
