package servicelog

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func openRead(path string, directory bool) (*os.File, error) {
	if filepath.Clean(path) != path {
		return nil, ErrUnsafe
	}
	if err := windowsplatform.ValidateLocalPath(path); err != nil {
		return nil, errors.Join(ErrUnsafe, err)
	}
	handle, err := openReadDriveRoot(path[:3])
	if err != nil {
		return nil, err
	}
	parts := strings.Split(path[3:], string(filepath.Separator))
	if path[3:] == "" {
		parts = nil
	}
	for i, part := range parts {
		handle, err = openReadChild(handle, part, i < len(parts)-1 || directory)
		if err != nil {
			return nil, err
		}
	}
	if len(parts) == 0 && !directory {
		return nil, errors.Join(ErrUnsafe, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), path), nil
}

// openReadChild consumes parent even if opening or validating the child fails.
func openReadChild(parent windows.Handle, part string, directory bool) (windows.Handle, error) {
	name, err := windows.NewNTUnicodeString(part)
	if err != nil {
		return 0, errors.Join(err, windows.CloseHandle(parent))
	}
	flags := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_NON_DIRECTORY_FILE)
	if directory {
		flags = windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_DIRECTORY_FILE
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: parent, ObjectName: name,
		Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	var next windows.Handle
	var status windows.IO_STATUS_BLOCK
	openErr := windows.NtCreateFile(&next, windows.GENERIC_READ|windows.SYNCHRONIZE, &attributes, &status, nil, 0,
		logReadSharing, windows.FILE_OPEN, flags, 0, 0)
	closeErr := windows.CloseHandle(parent)
	if openErr != nil {
		switch {
		case errors.Is(openErr, windows.STATUS_OBJECT_NAME_NOT_FOUND), errors.Is(openErr, windows.STATUS_OBJECT_PATH_NOT_FOUND):
			openErr = errors.Join(os.ErrNotExist, openErr)
		case errors.Is(openErr, windows.STATUS_REPARSE_POINT_ENCOUNTERED):
			openErr = errors.Join(ErrUnsafe, openErr)
		case errors.Is(openErr, windows.STATUS_ACCESS_DENIED):
			openErr = errors.Join(os.ErrPermission, openErr)
		}
		return 0, errors.Join(openErr, closeErr)
	}
	if closeErr != nil {
		return 0, errors.Join(closeErr, windows.CloseHandle(next))
	}
	if err := validateReadHandle(next, directory); err != nil {
		return 0, errors.Join(err, windows.CloseHandle(next))
	}
	return next, nil
}

const logReadSharing = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

func openReadDriveRoot(path string) (windows.Handle, error) {
	// A full NT path would reject the legitimate drive-letter link as a
	// reparse point. Use Win32 only for the root, then open descendants by handle.
	root, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, fmt.Errorf("encode log drive root: %w", err)
	}
	handle, err := windows.CreateFile(root, windows.GENERIC_READ|windows.SYNCHRONIZE, logReadSharing,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, fmt.Errorf("open log drive root: %w", err)
	}
	if err := validateReadHandle(handle, true); err != nil {
		return 0, errors.Join(err, windows.CloseHandle(handle))
	}
	return handle, nil
}

func validateReadHandle(handle windows.Handle, directory bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("inspect opened log path: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		!directory && info.NumberOfLinks != 1 {
		return ErrUnsafe
	}
	return nil
}
