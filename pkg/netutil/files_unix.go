//go:build !windows

package netutil

import (
	"os"
	"syscall"
)

func openRegularInput(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
