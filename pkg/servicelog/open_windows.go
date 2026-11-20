package servicelog

import (
	"errors"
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
	// Resolve only the drive root through Win32. OBJ_DONT_REPARSE on a full
	// \??\C: path rejects the legitimate object-manager drive-letter link.
	// Every filesystem component below that root is opened relative to a
	// validated directory handle, with reparse traversal still prohibited.
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil {
		return nil, err
	}
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	handle, err := windows.CreateFile(root, windows.GENERIC_READ|windows.SYNCHRONIZE, share,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, err
	}
	if err := validateReadHandle(handle, true); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	parts := strings.Split(path[3:], string(filepath.Separator))
	if path[3:] == "" {
		parts = nil
	}
	for i, part := range parts {
		name, err := windows.NewNTUnicodeString(part)
		if err != nil {
			return nil, errors.Join(err, windows.CloseHandle(handle))
		}
		childDirectory := i < len(parts)-1 || directory
		flags := uint32(windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_NON_DIRECTORY_FILE)
		if childDirectory {
			flags = windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_DIRECTORY_FILE
		}
		attributes := windows.OBJECT_ATTRIBUTES{
			Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: handle, ObjectName: name,
			Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
		}
		var next windows.Handle
		var status windows.IO_STATUS_BLOCK
		openErr := windows.NtCreateFile(&next, windows.GENERIC_READ|windows.SYNCHRONIZE, &attributes, &status, nil, 0,
			share, windows.FILE_OPEN, flags, 0, 0)
		closeErr := windows.CloseHandle(handle)
		if openErr != nil {
			if errors.Is(openErr, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(openErr, windows.STATUS_OBJECT_PATH_NOT_FOUND) {
				openErr = errors.Join(os.ErrNotExist, openErr)
			} else if errors.Is(openErr, windows.STATUS_REPARSE_POINT_ENCOUNTERED) {
				openErr = errors.Join(ErrUnsafe, openErr)
			} else if errors.Is(openErr, windows.STATUS_ACCESS_DENIED) {
				openErr = errors.Join(os.ErrPermission, openErr)
			}
			return nil, errors.Join(openErr, closeErr)
		}
		if closeErr != nil {
			return nil, errors.Join(closeErr, windows.CloseHandle(next))
		}
		handle = next
		if err := validateReadHandle(handle, childDirectory); err != nil {
			return nil, errors.Join(err, windows.CloseHandle(handle))
		}
	}
	if len(parts) == 0 && !directory {
		return nil, errors.Join(ErrUnsafe, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), path), nil
}

func validateReadHandle(handle windows.Handle, directory bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		!directory && info.NumberOfLinks != 1 {
		return ErrUnsafe
	}
	return nil
}
