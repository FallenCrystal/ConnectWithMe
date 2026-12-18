//go:build !windows

package direct

import (
	"net"
	"syscall"
)

// disableUDPConnReset is a no-op on non-Windows platforms.
func disableUDPConnReset(_ *net.UDPConn) error {
	return nil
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
		v6only, sockErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_V6ONLY)
	})
	if ctrlErr != nil {
		return false, ctrlErr
	}
	if sockErr != nil {
		return false, sockErr
	}
	return v6only != 0, nil
}
