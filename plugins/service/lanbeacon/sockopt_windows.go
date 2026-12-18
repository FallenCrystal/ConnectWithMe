//go:build windows

package lanbeacon

import (
	"net"

	"golang.org/x/sys/windows"
)

func configureBeaconSocket(conn *net.UDPConn, target *net.UDPAddr, multicastTTL int) error {
	if conn == nil || target == nil || target.IP == nil || !target.IP.IsMulticast() {
		return nil
	}
	rc, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	var sockErr error
	ctrlErr := rc.Control(func(fd uintptr) {
		h := windows.Handle(fd)
		if target.IP.To4() != nil {
			sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IP, windows.IP_MULTICAST_TTL, multicastTTL)
		} else {
			sockErr = windows.SetsockoptInt(h, windows.IPPROTO_IPV6, windows.IPV6_MULTICAST_HOPS, multicastTTL)
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}
