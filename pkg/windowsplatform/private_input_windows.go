package windowsplatform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openAnchoredPrivateInput(path string) (windows.Handle, error) {
	clean := filepath.Clean(path)
	root, err := windows.UTF16PtrFromString(clean[:3])
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("encode private input volume root: %w", err)
	}
	parent, err := windows.CreateFile(root, windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("open private input volume root: %w", err)
	}
	parts := strings.Split(clean[3:], string(filepath.Separator))
	for index, part := range parts {
		name, err := windows.NewNTUnicodeString(part)
		if err != nil {
			return windows.InvalidHandle, errors.Join(err, windows.CloseHandle(parent))
		}
		attributes := windows.OBJECT_ATTRIBUTES{
			Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
			RootDirectory: parent, ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
		}
		leaf := index == len(parts)-1
		access := uint32(windows.FILE_TRAVERSE | windows.FILE_READ_ATTRIBUTES | windows.SYNCHRONIZE)
		share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
		options := uint32(windows.FILE_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT)
		if leaf {
			access = windows.GENERIC_READ | windows.READ_CONTROL | windows.SYNCHRONIZE
			share = windows.FILE_SHARE_READ
			options = windows.FILE_NON_DIRECTORY_FILE | windows.FILE_OPEN_REPARSE_POINT | windows.FILE_SYNCHRONOUS_IO_NONALERT
		}
		var handle windows.Handle
		var status windows.IO_STATUS_BLOCK
		openErr := windows.NtCreateFile(&handle, access, &attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL,
			share, windows.FILE_OPEN, options, 0, 0)
		closeErr := windows.CloseHandle(parent)
		if openErr != nil || closeErr != nil {
			return windows.InvalidHandle, privateInputOpenError(handle, openErr, closeErr)
		}
		if leaf {
			return checkPrivateInputLeaf(handle)
		}
		parent = handle
	}
	return windows.InvalidHandle, errors.Join(errors.New("private input requires a file component"), windows.CloseHandle(parent))
}

func privateInputOpenError(handle windows.Handle, openErr, closeErr error) error {
	if openErr == nil {
		closeErr = errors.Join(closeErr, windows.CloseHandle(handle))
	}
	if errors.Is(openErr, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(openErr, windows.STATUS_OBJECT_PATH_NOT_FOUND) {
		openErr = os.ErrNotExist
	}
	return errors.Join(openErr, closeErr)
}

func checkPrivateInputLeaf(handle windows.Handle) (windows.Handle, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return windows.InvalidHandle, errors.Join(err, windows.CloseHandle(handle))
	}
	if info.NumberOfLinks != 1 {
		return windows.InvalidHandle, errors.Join(
			errors.New("private input must have exactly one hard link"), windows.CloseHandle(handle),
		)
	}
	return handle, nil
}
