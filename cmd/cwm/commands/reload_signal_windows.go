//go:build windows

package commands

import "os"

func watchReloadSignal() (<-chan os.Signal, func()) {
	return nil, func() {}
}
