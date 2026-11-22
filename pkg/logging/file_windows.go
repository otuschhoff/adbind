package logging

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func openLogFile(path string, create bool) (*os.File, error) {
	file, err := windowsplatform.OpenPrivateLogFile(path, create)
	if err != nil {
		return nil, fmt.Errorf("open private log file: %w", err)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(file.Fd()), &info); err != nil {
		return nil, errors.Join(err, file.Close())
	}
	if info.NumberOfLinks != 1 {
		return nil, errors.Join(errors.New("log file must be singly linked"), file.Close())
	}
	return file, nil
}

// Omission of FILE_SHARE_WRITE excludes competing writable owner handles.
func lockLogFile(*os.File) error { return nil }

func logDiskFull(err error) bool {
	return errors.Is(err, windows.ERROR_DISK_FULL) || errors.Is(err, windows.ERROR_HANDLE_DISK_FULL) || errors.Is(err, syscall.ENOSPC)
}
