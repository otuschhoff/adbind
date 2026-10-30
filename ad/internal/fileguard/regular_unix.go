//go:build !windows

package fileguard

import (
	"os"
	"syscall"
)

func openRegularInput(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
