//go:build windows

package direct

import (
	"net"
	"unsafe"

	"golang.org/x/sys/windows"
)

// disableUDPConnReset disables Winsock SIO_UDP_CONNRESET (0x9800000C) on conn
// so ICMP Port Unreachable responses do not cause subsequent ReadFrom calls on
// an unconnected UDP socket to fail with WSAECONNRESET.
func disableUDPConnReset(conn *net.UDPConn) error {
	if conn == nil {
		return nil
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var ioctlErr error
	ctrlErr := rc.Control(func(fd uintptr) {
		var flag uint32 // FALSE (0)
		var bytesReturned uint32
		ioctlErr = windows.WSAIoctl(
			windows.Handle(fd),
			windows.SIO_UDP_CONNRESET,
			(*byte)(unsafe.Pointer(&flag)),
			uint32(unsafe.Sizeof(flag)),
			nil,
			0,
			&bytesReturned,
			nil,
			0,
		)
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return ioctlErr
}

// isSocketIPv6Only reports whether an AF_INET6 UDP socket has IPV6_V6ONLY enabled.
func isSocketIPv6Only(conn *net.UDPConn) (bool, error) {
	if conn == nil {
		return false, nil
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		return false, err
	}
	var v6only int
	var sockErr error
	ctrlErr := rc.Control(func(fd uintptr) {
		v6only, sockErr = windows.GetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, windows.IPV6_V6ONLY)
	})
	if ctrlErr != nil {
		return false, ctrlErr
	}
	if sockErr != nil {
		return false, sockErr
	}
	return v6only != 0, nil
}
