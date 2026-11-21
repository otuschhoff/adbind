package fileguard

import (
	"errors"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func openRegularInput(path string) (*os.File, error) {
	if err := validateLocalPath(path); err != nil {
		return nil, err
	}
	pointer, err := windows.UTF16PtrFromString(filepath.Clean(path))
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original Windows path error.
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original Windows open error.
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return nil, errors.Join(errors.New("input must be a regular file, not a directory or reparse point"), windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), path), nil
}
