//go:build !unix && !windows

package lanbeacon

import "net"

func configureBeaconSocket(_ *net.UDPConn, _ *net.UDPAddr, _ int) error {
	return nil
}
