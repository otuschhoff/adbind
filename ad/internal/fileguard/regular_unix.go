//go:build !windows

package fileguard

import (
	"os"
	"syscall"
)

func openRegularInput(path string) (*os.File, error) {
	//nolint:wrapcheck // Preserve the original filesystem error; the caller checks the opened handle.
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- Caller-selected trust input may use host CA symlinks.
}
