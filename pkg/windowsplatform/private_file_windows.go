package windowsplatform

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// OpenPrivateFile refuses reparse points and validates a protected owner ACL.
// Creation is exclusive and supplies an explicit ACL, rather than relying on
// an inherited (unprotected) file DACL.
func OpenPrivateFile(path string, create bool) (*os.File, error) {
	return openPrivateFile(path, create, create, false)
}

// OpenPrivateWritableFile opens an exclusive, validated private file for an
// owner that must retain write access across restart (such as a bounded log).
func OpenPrivateWritableFile(path string, create bool) (*os.File, error) {
	return openPrivateFile(path, create, true, false)
}

// OpenPrivateLogFile retains writer exclusivity while allowing log readers that
// share write/delete access to survive active-file writes and later rotation.
func OpenPrivateLogFile(path string, create bool) (*os.File, error) {
	return openPrivateFile(path, create, true, true)
}

func openPrivateFile(path string, create, writable, logReaders bool) (*os.File, error) {
	if err := ValidateLocalPath(path); err != nil {
		return nil, err
	}
	sid, err := currentSID()
	if err != nil {
		return nil, err
	}
	if !create && !writable {
		pointer, err := windows.UTF16PtrFromString(filepath.Clean(path))
		if err != nil {
			return nil, err
		}
		handle, err := windows.CreateFile(pointer, windows.GENERIC_READ|windows.READ_CONTROL, windows.FILE_SHARE_READ,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
		if err != nil {
			return nil, err
		}
		if err := validatePrivateHandleAccess(handle, sid, false, true); err != nil {
			return nil, errors.Join(err, windows.CloseHandle(handle))
		}
		return os.NewFile(uintptr(handle), path), nil
	}
	directory, err := privateDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(directory)
	name, err := windows.NewNTUnicodeString(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: directory,
		ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	access, disposition, share := uint32(windows.GENERIC_READ|windows.READ_CONTROL|windows.SYNCHRONIZE), uint32(windows.FILE_OPEN), uint32(windows.FILE_SHARE_READ)
	if writable {
		access |= windows.GENERIC_WRITE
		share = 0
	}
	if create {
		descriptor, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid + ")")
		if err != nil {
			return nil, err
		}
		attributes.SecurityDescriptor = descriptor
		access |= windows.GENERIC_WRITE
		disposition, share = windows.FILE_CREATE, 0
	}
	if logReaders {
		share = windows.FILE_SHARE_READ | windows.FILE_SHARE_DELETE
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access, &attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL, share, disposition,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
		return nil, os.ErrExist
	}
	if errors.Is(err, windows.STATUS_OBJECT_NAME_NOT_FOUND) {
		return nil, os.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	if err := validatePrivateHandleAccess(handle, sid, false, !writable); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), path), nil
}
