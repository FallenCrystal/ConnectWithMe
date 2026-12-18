//go:build linux

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

type linuxTUN struct {
	name string
	mtu  int
	file *os.File
	once sync.Once
}

type ifreqFlags struct {
	name  [unix.IFNAMSIZ]byte
	flags uint16
	pad   [22]byte
}

type ifreqMTU struct {
	name [unix.IFNAMSIZ]byte
	mtu  int32
	pad  [20]byte
}

// OpenSystemTUN opens a pure-Go Linux TUN device via /dev/net/tun and TUNSETIFF ioctl.
func OpenSystemTUN(opts DeviceOptions) (TUNDevice, error) {
	if opts.MTU <= 0 {
		opts.MTU = defaultMTU
	}

	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}

	var ifr ifreqFlags
	if opts.Name != "" {
		if len(opts.Name) >= unix.IFNAMSIZ {
			_ = unix.Close(fd)
			return nil, fmt.Errorf("interface name %q exceeds IFNAMSIZ-1 (%d)", opts.Name, unix.IFNAMSIZ-1)
		}
		copy(ifr.name[:unix.IFNAMSIZ-1], opts.Name)
	}
	ifr.flags = unix.IFF_TUN | unix.IFF_NO_PI

	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.TUNSETIFF), uintptr(unsafe.Pointer(&ifr)))
	if errno != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("ioctl TUNSETIFF: %w", errno)
	}

	ifName := unix.ByteSliceToString(ifr.name[:])
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set nonblock on %s: %w", ifName, err)
	}

	f := os.NewFile(uintptr(fd), "/dev/net/tun")
	if f == nil {
		_ = unix.Close(fd)
		return nil, errors.New("os.NewFile returned nil for /dev/net/tun")
	}

	dev := &linuxTUN{
		name: ifName,
		mtu:  opts.MTU,
		file: f,
	}

	if opts.AutoSetup {
		if err := setupLinuxInterface(ifName, opts.MTU, opts.LocalCIDRs, opts.Routes); err != nil {
			_ = dev.Close()
			return nil, fmt.Errorf("configure linux tun %s: %w", ifName, err)
		}
	}

	return dev, nil
}

func (d *linuxTUN) Name() string { return d.name }
func (d *linuxTUN) MTU() int     { return d.mtu }

func (d *linuxTUN) ReadPacket(buf []byte) (int, error) {
	return d.file.Read(buf)
}

func (d *linuxTUN) WritePacket(pkt []byte) (int, error) {
	return d.file.Write(pkt)
}

func (d *linuxTUN) Close() error {
	var err error
	d.once.Do(func() {
		err = d.file.Close()
	})
	return err
}

func setupLinuxInterface(ifName string, mtu int, localCIDRs, routes []netip.Prefix) error {
	if err := setLinuxLinkMTUAndUp(ifName, mtu); err != nil {
		return err
	}
	iface, err := net.InterfaceByName(ifName)
	if err != nil {
		return fmt.Errorf("lookup interface %s: %w", ifName, err)
	}

	if len(localCIDRs) == 0 && len(routes) == 0 {
		return nil
	}

	nlFD, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open netlink socket: %w", err)
	}
	defer func() { _ = unix.Close(nlFD) }()

	if err := unix.Bind(nlFD, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("bind netlink socket: %w", err)
	}

	var seq uint32 = 1
	for _, cidr := range localCIDRs {
		if !cidr.IsValid() {
			continue
		}
		if err := nlAddAddress(nlFD, seq, iface.Index, cidr); err != nil {
			return fmt.Errorf("add address %s: %w", cidr, err)
		}
		seq++
	}
	for _, route := range routes {
		if !route.IsValid() {
			continue
		}
		if err := nlAddRoute(nlFD, seq, iface.Index, route.Masked()); err != nil {
			return fmt.Errorf("add route %s: %w", route, err)
		}
		seq++
	}
	return nil
}

func setLinuxLinkMTUAndUp(ifName string, mtu int) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		fd, err = unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			return fmt.Errorf("open ioctl control socket: %w", err)
		}
	}
	defer func() { _ = unix.Close(fd) }()

	var mreq ifreqMTU
	copy(mreq.name[:unix.IFNAMSIZ-1], ifName)
	mreq.mtu = int32(mtu)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCSIFMTU), uintptr(unsafe.Pointer(&mreq))); errno != 0 {
		return fmt.Errorf("SIOCSIFMTU: %w", errno)
	}

	var freq ifreqFlags
	copy(freq.name[:unix.IFNAMSIZ-1], ifName)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCGIFFLAGS), uintptr(unsafe.Pointer(&freq))); errno != 0 {
		return fmt.Errorf("SIOCGIFFLAGS: %w", errno)
	}
	freq.flags |= unix.IFF_UP | unix.IFF_RUNNING
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(unix.SIOCSIFFLAGS), uintptr(unsafe.Pointer(&freq))); errno != 0 {
		return fmt.Errorf("SIOCSIFFLAGS: %w", errno)
	}
	return nil
}

func nlAlign4(n int) int {
	return (n + 3) &^ 3
}

func appendRtAttr(buf []byte, attrType uint16, payload []byte) []byte {
	attrLen := unix.SizeofRtAttr + len(payload)
	aligned := nlAlign4(attrLen)
	start := len(buf)
	buf = append(buf, make([]byte, aligned)...)
	binary.NativeEndian.PutUint16(buf[start:start+2], uint16(attrLen))
	binary.NativeEndian.PutUint16(buf[start+2:start+4], attrType)
	copy(buf[start+4:], payload)
	return buf
}

func nlAddAddress(fd int, seq uint32, ifIndex int, cidr netip.Prefix) error {
	addr := cidr.Addr().Unmap()
	var family uint8
	var rawIP []byte
	if addr.Is4() {
		family = unix.AF_INET
		a4 := addr.As4()
		rawIP = a4[:]
	} else {
		family = unix.AF_INET6
		a16 := addr.As16()
		rawIP = a16[:]
	}

	buf := make([]byte, unix.SizeofNlMsghdr+unix.SizeofIfAddrmsg)
	// IfAddrmsg starts at SizeofNlMsghdr
	ifa := buf[unix.SizeofNlMsghdr:]
	ifa[0] = family
	ifa[1] = uint8(cidr.Bits())
	ifa[2] = 0 // flags
	ifa[3] = 0 // scope (RT_SCOPE_UNIVERSE)
	binary.NativeEndian.PutUint32(ifa[4:8], uint32(ifIndex))

	buf = appendRtAttr(buf, unix.IFA_LOCAL, rawIP)
	buf = appendRtAttr(buf, unix.IFA_ADDRESS, rawIP)

	return sendNetlinkAndCheckAck(fd, buf, unix.RTM_NEWADDR, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_EXCL, seq)
}

func nlAddRoute(fd int, seq uint32, ifIndex int, prefix netip.Prefix) error {
	addr := prefix.Addr().Unmap()
	var family uint8
	var rawIP []byte
	if addr.Is4() {
		family = unix.AF_INET
		a4 := addr.As4()
		rawIP = a4[:]
	} else {
		family = unix.AF_INET6
		a16 := addr.As16()
		rawIP = a16[:]
	}

	buf := make([]byte, unix.SizeofNlMsghdr+unix.SizeofRtMsg)
	rtm := buf[unix.SizeofNlMsghdr:]
	rtm[0] = family
	rtm[1] = uint8(prefix.Bits()) // Dst_len
	rtm[2] = 0                    // Src_len
	rtm[3] = 0                    // Tos
	rtm[4] = unix.RT_TABLE_MAIN   // Table
	rtm[5] = unix.RTPROT_STATIC   // Protocol
	rtm[6] = unix.RT_SCOPE_LINK   // Scope
	rtm[7] = unix.RTN_UNICAST     // Type

	if prefix.Bits() > 0 {
		buf = appendRtAttr(buf, unix.RTA_DST, rawIP)
	}
	var oif [4]byte
	binary.NativeEndian.PutUint32(oif[:], uint32(ifIndex))
	buf = appendRtAttr(buf, unix.RTA_OIF, oif[:])

	return sendNetlinkAndCheckAck(fd, buf, unix.RTM_NEWROUTE, unix.NLM_F_REQUEST|unix.NLM_F_ACK|unix.NLM_F_CREATE|unix.NLM_F_REPLACE, seq)
}

func sendNetlinkAndCheckAck(fd int, buf []byte, msgType, flags uint16, seq uint32) error {
	binary.NativeEndian.PutUint32(buf[0:4], uint32(len(buf)))
	binary.NativeEndian.PutUint16(buf[4:6], msgType)
	binary.NativeEndian.PutUint16(buf[6:8], flags)
	binary.NativeEndian.PutUint32(buf[8:12], seq)
	binary.NativeEndian.PutUint32(buf[12:16], 0)

	if err := unix.Sendto(fd, buf, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return err
	}

	resp := make([]byte, 4096)
	n, _, err := unix.Recvfrom(fd, resp, 0)
	if err != nil {
		return err
	}
	if n < unix.SizeofNlMsghdr+4 {
		return errors.New("short netlink response")
	}
	rType := binary.NativeEndian.Uint16(resp[4:6])
	if rType != unix.NLMSG_ERROR {
		return nil
	}
	errCode := int32(binary.NativeEndian.Uint32(resp[unix.SizeofNlMsghdr : unix.SizeofNlMsghdr+4]))
	if errCode == 0 {
		return nil
	}
	errno := syscall.Errno(-errCode)
	if errors.Is(errno, syscall.EEXIST) {
		return nil
	}
	return errno
}
