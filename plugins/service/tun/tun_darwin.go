//go:build darwin

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	utunControlName = "com.apple.net.utun_control"
	utunOptIfname   = 2
	sysprotoControl = 2 // SYSPROTO_CONTROL from <sys/sys_domain.h>
	ctliocginfo     = 0xc0644e03
)

type ctlInfo struct {
	id   uint32
	name [96]byte
}

type darwinIfreqMTU struct {
	name [unix.IFNAMSIZ]byte
	mtu  int32
	pad  [12]byte
}

type darwinTUN struct {
	name    string
	mtu     int
	file    *os.File
	readMu  sync.Mutex
	readBuf []byte
	writeMu sync.Mutex
	wrBuf   []byte
	once    sync.Once
}

// OpenSystemTUN opens a pure-Go macOS utun device using AF_SYSTEM / SYSPROTO_CONTROL.
func OpenSystemTUN(opts DeviceOptions) (TUNDevice, error) {
	if opts.MTU <= 0 {
		opts.MTU = defaultMTU
	}

	unit, err := parseDarwinUnit(opts.Name)
	if err != nil {
		return nil, err
	}

	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("socket AF_SYSTEM: %w", err)
	}
	unix.CloseOnExec(fd)

	var info ctlInfo
	copy(info.name[:], utunControlName)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), ctliocginfo, uintptr(unsafe.Pointer(&info))); errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("ioctl CTLIOCGINFO: %w", errno)
	}

	if err := unix.Connect(fd, &unix.SockaddrCtl{
		ID:   info.id,
		Unit: unit,
	}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("connect utun control socket: %w", err)
	}

	ifName, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("getsockopt UTUN_OPT_IFNAME: %w", err)
	}
	ifName = strings.TrimRight(ifName, "\x00")

	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set nonblock on %s: %w", ifName, err)
	}

	f := os.NewFile(uintptr(fd), ifName)
	if f == nil {
		_ = unix.Close(fd)
		return nil, errors.New("os.NewFile returned nil for utun socket")
	}

	bufCap := opts.MTU + 64
	if bufCap < 4096 {
		bufCap = 4096
	}
	dev := &darwinTUN{
		name:    ifName,
		mtu:     opts.MTU,
		file:    f,
		readBuf: make([]byte, bufCap+4),
		wrBuf:   make([]byte, bufCap+4),
	}

	if opts.AutoSetup {
		if err := setupDarwinInterface(ifName, opts.MTU, opts.LocalCIDRs, opts.Routes); err != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("configure darwin utun %s: %w", ifName, err)
		}
	}

	return dev, nil
}

func parseDarwinUnit(name string) (uint32, error) {
	s := strings.TrimSpace(name)
	if s == "" || s == "utun" {
		return 0, nil
	}
	numStr, ok := strings.CutPrefix(s, "utun")
	if !ok || numStr == "" {
		return 0, fmt.Errorf("macOS utun interface name must be empty, \"utun\", or \"utun<N>\", got %q", name)
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid macOS utun unit in %q", name)
	}
	return uint32(n + 1), nil
}

func (d *darwinTUN) Name() string { return d.name }
func (d *darwinTUN) MTU() int     { return d.mtu }

func (d *darwinTUN) ReadPacket(buf []byte) (int, error) {
	d.readMu.Lock()
	defer d.readMu.Unlock()

	if cap(d.readBuf) < len(buf)+4 {
		d.readBuf = make([]byte, len(buf)+4)
	}
	raw := d.readBuf[:len(buf)+4]
	n, err := d.file.Read(raw)
	if err != nil {
		return 0, err
	}
	if n < 4 {
		return 0, io.ErrUnexpectedEOF
	}
	copied := copy(buf, raw[4:n])
	return copied, nil
}

func (d *darwinTUN) WritePacket(pkt []byte) (int, error) {
	if len(pkt) == 0 {
		return 0, errors.New("empty IP packet")
	}
	var af uint32
	switch pkt[0] >> 4 {
	case 4:
		af = unix.AF_INET
	case 6:
		af = unix.AF_INET6
	default:
		return 0, fmt.Errorf("unsupported IP version %d", pkt[0]>>4)
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	total := len(pkt) + 4
	if cap(d.wrBuf) < total {
		d.wrBuf = make([]byte, total)
	}
	frame := d.wrBuf[:total]
	binary.BigEndian.PutUint32(frame[0:4], af)
	copy(frame[4:], pkt)

	n, err := d.file.Write(frame)
	if err != nil {
		return 0, err
	}
	if n < 4 {
		return 0, io.ErrShortWrite
	}
	return n - 4, nil
}

func (d *darwinTUN) Close() error {
	var err error
	d.once.Do(func() {
		err = d.file.Close()
	})
	return err
}

func setupDarwinInterface(ifName string, mtu int, localCIDRs, routes []netip.Prefix) error {
	// Set MTU via pure-Go SIOCSIFMTU ioctl.
	ctrlFD, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return fmt.Errorf("open control socket: %w", err)
	}
	defer func() { _ = unix.Close(ctrlFD) }()

	var ifr darwinIfreqMTU
	copy(ifr.name[:unix.IFNAMSIZ-1], ifName)
	ifr.mtu = int32(mtu)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(ctrlFD), uintptr(unix.SIOCSIFMTU), uintptr(unsafe.Pointer(&ifr))); errno != 0 {
		return fmt.Errorf("SIOCSIFMTU: %w", errno)
	}

	for _, cidr := range localCIDRs {
		if !cidr.IsValid() {
			continue
		}
		addr := cidr.Addr().Unmap()
		if addr.Is4() {
			cmd := exec.Command("/sbin/ifconfig", ifName, "inet", cidr.String(), addr.String(), "up")
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("ifconfig inet %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
			}
			// Install subnet route on point-to-point utun interface.
			if cidr.Bits() < 32 {
				rcmd := exec.Command("/sbin/route", "-n", "add", "-net", cidr.Masked().String(), "-interface", ifName)
				_ = rcmd.Run()
			}
		} else {
			cmd := exec.Command("/sbin/ifconfig", ifName, "inet6", cidr.String(), "up")
			if out, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("ifconfig inet6 %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
			}
			if cidr.Bits() < 128 {
				rcmd := exec.Command("/sbin/route", "-n", "add", "-inet6", "-net", cidr.Masked().String(), "-interface", ifName)
				_ = rcmd.Run()
			}
		}
	}

	for _, route := range routes {
		if !route.IsValid() {
			continue
		}
		masked := route.Masked()
		var cmd *exec.Cmd
		if masked.Addr().Is4() {
			cmd = exec.Command("/sbin/route", "-n", "add", "-net", masked.String(), "-interface", ifName)
		} else {
			cmd = exec.Command("/sbin/route", "-n", "add", "-inet6", "-net", masked.String(), "-interface", ifName)
		}
		_ = cmd.Run()
	}
	return nil
}
