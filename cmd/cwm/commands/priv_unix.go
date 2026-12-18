//go:build !windows

package commands

import "os"

func isPrivileged() bool {
	return os.Geteuid() == 0
}
