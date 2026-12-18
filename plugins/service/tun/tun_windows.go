//go:build windows

package tun

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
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
		if err := setupWindowsInterface(ifName, opts.MTU, opts.LocalCIDRs, opts.Routes, opts.Logger); err != nil {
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

func defaultNetshRunner(args ...string) ([]byte, error) {
	return exec.Command("netsh", args...).CombinedOutput()
}

func setupWindowsInterface(ifName string, mtu int, localCIDRs, routes []netip.Prefix, logger *slog.Logger) error {
	return setupWindowsInterfaceWithRunner(ifName, mtu, localCIDRs, routes, logger, defaultNetshRunner)
}

func setupWindowsInterfaceWithRunner(
	ifName string,
	mtu int,
	localCIDRs, routes []netip.Prefix,
	logger *slog.Logger,
	run func(args ...string) ([]byte, error),
) error {
	if logger == nil {
		logger = slog.Default()
	}

	var hasV4, hasV6 bool
	localSubnets := make(map[netip.Prefix]bool, len(localCIDRs))
	localPrefixes := make([]netip.Prefix, 0, len(localCIDRs))
	for _, cidr := range localCIDRs {
		norm, ok := normalizeWindowsPrefix(cidr)
		if !ok {
			continue
		}
		if norm.Addr().Is4() {
			hasV4 = true
		} else {
			hasV6 = true
		}
		masked := norm.Masked()
		if !localSubnets[masked] {
			localSubnets[masked] = true
			localPrefixes = append(localPrefixes, masked)
		}
	}
	for _, route := range routes {
		norm, ok := normalizeWindowsPrefix(route)
		if !ok {
			continue
		}
		if norm.Addr().Is4() {
			hasV4 = true
		} else {
			hasV6 = true
		}
	}

	// 1. Configure static IPv4/IPv6 addresses first so protocol subinterfaces are active.
	firstV4 := true
	for _, cidr := range localCIDRs {
		norm, ok := normalizeWindowsPrefix(cidr)
		if !ok {
			continue
		}
		addr := norm.Addr()
		if addr.Is4() {
			mask := ipv4MaskString(norm.Bits())
			var args []string
			if firstV4 {
				args = []string{"interface", "ipv4", "set", "address", "name=" + ifName, "source=static", "address=" + addr.String(), "mask=" + mask, "store=active"}
				firstV4 = false
			} else {
				args = []string{"interface", "ipv4", "add", "address", "name=" + ifName, "address=" + addr.String(), "mask=" + mask, "store=active"}
			}
			if out, err := run(args...); err != nil {
				return fmt.Errorf("netsh ipv4 address %s: %w (%s)", norm, err, strings.TrimSpace(string(out)))
			}
		} else {
			if out, err := run("interface", "ipv6", "add", "address", "interface="+ifName, "address="+norm.String(), "store=active"); err != nil {
				return fmt.Errorf("netsh ipv6 address %s: %w (%s)", norm, err, strings.TrimSpace(string(out)))
			}
		}
	}

	var setupErrs []error

	// 2. Configure MTU for each active address family and surface any netsh failure clearly.
	setSubinterfaceMTU := func(family string) {
		out, err := run("interface", family, "set", "subinterface", ifName, "mtu="+strconv.Itoa(mtu), "store=active")
		if err != nil {
			trimmed := strings.TrimSpace(string(out))
			logger.Warn("service.tun windows netsh set subinterface MTU failed",
				"interface", ifName,
				"family", family,
				"mtu", mtu,
				"output", trimmed,
				"err", err,
			)
			setupErrs = append(setupErrs, fmt.Errorf("netsh %s set subinterface %q mtu=%d: %w (%s)", family, ifName, mtu, err, trimmed))
		}
	}
	if hasV4 {
		setSubinterfaceMTU("ipv4")
	}
	if hasV6 {
		setSubinterfaceMTU("ipv6")
	}

	// 3. Install peer/subnet routes (skipping exact on-link local subnets already added with interface addresses,
	// falling back to "set route" if a route already exists, and surfacing persistent failures clearly).
	seenRoutes := make(map[netip.Prefix]bool, len(routes))
	for _, route := range routes {
		norm, ok := normalizeWindowsPrefix(route)
		if !ok {
			continue
		}
		addr := norm.Addr()
		masked := norm.Masked()
		if seenRoutes[masked] || localSubnets[masked] {
			continue
		}
		seenRoutes[masked] = true

		family := "ipv6"
		if addr.Is4() {
			family = "ipv4"
		}
		addOut, addErr := run("interface", family, "add", "route", "prefix="+masked.String(), "interface="+ifName, "store=active")
		if addErr == nil {
			continue
		}
		// Fallback to "set route" in case a matching route already exists on the interface.
		setOut, setErr := run("interface", family, "set", "route", "prefix="+masked.String(), "interface="+ifName, "store=active")
		if setErr == nil {
			continue
		}
		addTrim := strings.TrimSpace(string(addOut))
		setTrim := strings.TrimSpace(string(setOut))
		if prefixCoveredByLocalSubnets(masked, localPrefixes) {
			logger.Warn("service.tun windows netsh route setup failed for prefix already covered by local subnet",
				"interface", ifName,
				"family", family,
				"route", masked.String(),
				"add_err", addErr,
				"add_output", addTrim,
				"set_err", setErr,
				"set_output", setTrim,
			)
			continue
		}
		logger.Warn("service.tun windows netsh route setup failed",
			"interface", ifName,
			"family", family,
			"route", masked.String(),
			"add_err", addErr,
			"add_output", addTrim,
			"set_err", setErr,
			"set_output", setTrim,
		)
		setupErrs = append(setupErrs, fmt.Errorf("netsh %s route %s: add failed (%w: %s); set failed (%w: %s)",
			family, masked, addErr, addTrim, setErr, setTrim))
	}

	return errors.Join(setupErrs...)
}

func normalizeWindowsPrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	addr := p.Addr()
	bits := p.Bits()
	if addr.Is4In6() {
		addr = addr.Unmap()
		bits -= 96
		if bits < 0 {
			bits = 0
		}
	}
	norm := netip.PrefixFrom(addr, bits)
	return norm, norm.IsValid()
}

func prefixCoveredByLocalSubnets(route netip.Prefix, localSubnets []netip.Prefix) bool {
	for _, sub := range localSubnets {
		if sub.Addr().Is4() != route.Addr().Is4() {
			continue
		}
		if sub.Bits() <= route.Bits() && sub.Contains(route.Addr()) {
			return true
		}
	}
	return false
}

func ipv4MaskString(bits int) string {
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << uint(32-bits)
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(mask>>24), byte(mask>>16), byte(mask>>8), byte(mask))
}
