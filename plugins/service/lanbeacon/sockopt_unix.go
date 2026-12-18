//go:build unix

package lanbeacon

import (
	"net"

	"golang.org/x/sys/unix"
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
		if target.IP.To4() != nil {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, multicastTTL)
		} else {
			sockErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MULTICAST_HOPS, multicastTTL)
		}
	})
	if ctrlErr != nil {
		return ctrlErr
	}
	return sockErr
}
