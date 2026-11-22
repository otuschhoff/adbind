package windowsplatform

import (
	"errors"
	"fmt"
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
	if pathErr := ValidateLocalPath(path); pathErr != nil {
		return nil, pathErr
	}
	sid, err := currentSID()
	if err != nil {
		return nil, err
	}
	if !create && !writable {
		handle, openInputErr := openAnchoredPrivateInput(path)
		if openInputErr != nil {
			return nil, openInputErr
		}

		if validateAccessErr := validatePrivateHandleAccess(handle, sid, false, true); validateAccessErr != nil {
			return nil, errors.Join(validateAccessErr, windows.CloseHandle(handle))
		}
		return os.NewFile(uintptr(handle), path), nil
	}
	directory, err := privateDirectory(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	file, err := openPrivateFileRelative(directory, path, sid, create, writable, logReaders)
	if closeErr := windows.CloseHandle(directory); closeErr != nil {
		err = errors.Join(err, fmt.Errorf("close private file parent directory: %w", closeErr))
		if file != nil {
			if fileErr := file.Close(); fileErr != nil {
				err = errors.Join(err, fmt.Errorf("close private file after directory cleanup failed: %w", fileErr))
			}
		}
		return nil, err
	}
	return file, err
}

func openPrivateFileRelative(directory windows.Handle, path, sid string, create, writable, logReaders bool) (*os.File, error) {
	name, err := windows.NewNTUnicodeString(filepath.Base(path))
	if err != nil {
		return nil, fmt.Errorf("encode private file name: %w", err)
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
		descriptor, securityDescriptorErr := windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid + ")")
		if securityDescriptorErr != nil {
			return nil, fmt.Errorf("build private file security descriptor: %w", securityDescriptorErr)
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
		return nil, fmt.Errorf("open private file relative to parent directory: %w", err)
	}
	if err := validatePrivateHandleAccess(handle, sid, false, !writable); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), path), nil
}
