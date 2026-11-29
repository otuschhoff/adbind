//go:build !linux && !windows

package netutil

import (
	"os"
	"syscall"
)

func openUnderCheckedParents(path string, rootOnly bool) (*os.File, error) {
	validate := ValidateOwnedParents
	if rootOnly {
		validate = ValidateRootControlledParents
	}
	if err := validate(path); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
