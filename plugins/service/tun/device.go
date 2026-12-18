package tun

import (
	"fmt"
	"log/slog"
	"net/netip"

	"ConnectWithMe/core/contract"
)

// ErrUnsupportedPlatform is returned on operating systems without a native TUN backend.
var ErrUnsupportedPlatform = fmt.Errorf("%w: system TUN device is not supported on this platform", contract.ErrNotSupported)

// TUNDevice abstracts a Layer-3 virtual network interface.
// Implementations handle any OS-specific packet framing internally so that
// ReadPacket and WritePacket always transfer raw IPv4/IPv6 packets.
type TUNDevice interface {
	ReadPacket(buf []byte) (int, error)
	WritePacket(pkt []byte) (int, error)
	MTU() int
	Name() string
	Close() error
}

// DeviceOptions configures creation and optional OS-level setup of a TUN device.
type DeviceOptions struct {
	Name       string
	MTU        int
	LocalCIDRs []netip.Prefix
	Routes     []netip.Prefix
	AutoSetup  bool
	WintunDLL  string
	Logger     *slog.Logger
}

// DeviceFactory constructs a TUNDevice for a service.tun instance.
type DeviceFactory func(opts DeviceOptions) (TUNDevice, error)
