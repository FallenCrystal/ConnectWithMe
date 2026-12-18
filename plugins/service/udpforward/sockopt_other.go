//go:build !windows

package udpforward

import "net"

// disableUDPConnReset is a no-op on non-Windows platforms.
func disableUDPConnReset(_ *net.UDPConn) error {
	return nil
}
