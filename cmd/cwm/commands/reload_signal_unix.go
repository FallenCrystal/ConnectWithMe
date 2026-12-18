//go:build !windows

package commands

import (
	"os"
	"os/signal"
	"syscall"
)

func watchReloadSignal() (<-chan os.Signal, func()) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGHUP)
	return ch, func() {
		signal.Stop(ch)
	}
}
