//go:build unix

package stracedecode

import (
	"os"
	"syscall"
)

func openCapture(path string) (*os.File, error) {
	// A FIFO must not wait for a writer before we can check its type.
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) //nolint:gosec,wrapcheck // Read the operator-selected path and retain the original path error.
}
