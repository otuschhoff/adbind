package netutil

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/internal/ownedopen"
)

func openUnderCheckedParents(path string, rootOnly bool) (*os.File, error) {
	file, err := ownedopen.Open(path, unix.O_RDONLY, 0, rootOnly, false)
	if err != nil {
		return nil, fmt.Errorf("open under trusted parents: %w", err)
	}
	return file, nil
}
