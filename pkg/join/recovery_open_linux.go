package join

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/internal/ownedopen"
)

func openJoinLock(path string) (*os.File, error) {
	file, err := ownedopen.Open(path, unix.O_CREAT|unix.O_RDWR, 0o600, false, true)
	if err != nil {
		return nil, fmt.Errorf("open lock under trusted parents: %w", err)
	}
	return file, nil
}

func openJoinSyncDirectory(path string) (*os.File, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve recovery directory: %w", err)
	}
	if absolute == "/" {
		absolute = "/."
	}
	dir, err := ownedopen.Open(absolute, unix.O_RDONLY|unix.O_DIRECTORY, 0, false, false)
	if err != nil {
		return nil, fmt.Errorf("open sync directory under trusted parents: %w", err)
	}
	return dir, nil
}
