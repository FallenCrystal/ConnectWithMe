//go:build !linux && !darwin && !windows

package tun

// OpenSystemTUN returns ErrUnsupportedPlatform on operating systems without a native TUN implementation.
func OpenSystemTUN(_ DeviceOptions) (TUNDevice, error) {
	return nil, ErrUnsupportedPlatform
}
