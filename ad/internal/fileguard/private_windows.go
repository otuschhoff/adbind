package fileguard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openPrivateInput(path string) (*os.File, error) {
	if err := validateLocalPath(path); err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	handle, err := openAnchoredPrivateInput(path)
	if err != nil {
		return nil, err
	}
	if err := validatePrivateHandle(handle, user.User.Sid.String()); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), path), nil
}

func validateLocalPath(path string) error {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || len(volume) != 2 || volume[1] != ':' ||
		!((volume[0] >= 'A' && volume[0] <= 'Z') || (volume[0] >= 'a' && volume[0] <= 'z')) {
		return errors.New("Windows paths must be absolute local-drive paths, not UNC or device paths")
	}
	if strings.ContainsAny(path[2:], ":\x00\r\n") {
		return errors.New("Windows paths cannot contain alternate streams or control characters")
	}
	clean := filepath.Clean(path)
	root, err := windows.UTF16PtrFromString(clean[:3])
	if err != nil {
		return err
	}
	drive := windows.GetDriveType(root)
	if drive != windows.DRIVE_FIXED && drive != windows.DRIVE_RAMDISK {
		return errors.New("Windows private paths require a fixed local drive or RAM disk")
	}
	parts := strings.Split(clean[3:], string(filepath.Separator))
	for _, part := range parts {
		if part != "" && (strings.TrimRight(part, ". ") != part || deviceName(part)) {
			return errors.New("Windows paths cannot contain ambiguous or reserved device names")
		}
	}
	current := clean[:3]
	for _, part := range parts {
		current = filepath.Join(current, part)
		pointer, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return err
		}
		attributes, err := windows.GetFileAttributes(pointer)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			break
		}
		if err != nil {
			return err
		}
		if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("Windows paths cannot traverse reparse points")
		}
	}
	return nil
}

func deviceName(part string) bool {
	name := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
	switch name {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	for _, prefix := range []string{"COM", "LPT"} {
		if strings.HasPrefix(name, prefix) {
			number := []rune(strings.TrimPrefix(name, prefix))
			if len(number) == 1 && strings.ContainsRune("123456789\u00b9\u00b2\u00b3", number[0]) {
				return true
			}
		}
	}
	return false
}

func openAnchoredPrivateInput(path string) (windows.Handle, error) {
	clean := filepath.Clean(path)
	root, err := windows.UTF16PtrFromString(clean[:3])
	if err != nil {
		return windows.InvalidHandle, err
	}
	parent, err := windows.CreateFile(root, windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, err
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
			if openErr == nil {
				closeErr = errors.Join(closeErr, windows.CloseHandle(handle))
			}
			if errors.Is(openErr, windows.STATUS_OBJECT_NAME_NOT_FOUND) || errors.Is(openErr, windows.STATUS_OBJECT_PATH_NOT_FOUND) {
				openErr = os.ErrNotExist
			}
			return windows.InvalidHandle, errors.Join(openErr, closeErr)
		}
		if leaf {
			var info windows.ByHandleFileInformation
			if err := windows.GetFileInformationByHandle(handle, &info); err != nil || info.NumberOfLinks != 1 {
				if err == nil {
					err = errors.New("private input must have exactly one hard link")
				}
				return windows.InvalidHandle, errors.Join(err, windows.CloseHandle(handle))
			}
			return handle, nil
		}
		parent = handle
	}
	return windows.InvalidHandle, errors.Join(errors.New("private input requires a file component"), windows.CloseHandle(parent))
}

func validatePrivateHandle(handle windows.Handle, sid string) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return errors.New("private state must not use reparse points or unexpected file types")
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return errors.Join(errors.New("private state owner is unavailable"), err)
	}
	trusted := func(value string) bool { return value == sid || value == "S-1-5-18" || value == "S-1-5-32-544" }
	if !trusted(owner.String()) {
		return errors.New("private state owner is not the current user, SYSTEM or Administrators")
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return err
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 || acl.AceCount > 16 {
		return errors.Join(errors.New("private state requires a bounded non-null DACL"), err)
	}
	const fileAllAccess = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
	currentUser := false
	managed := make(map[string]bool)
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, index, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("private state permits only explicit allow grants to trusted identities")
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			return errors.New("private state cannot use inherit-only access grants")
		}
		// ACCESS_ALLOWED_ACE stores its variable-length SID starting at SidStart.
		identity := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !identity.IsValid() || !trusted(identity.String()) {
			return errors.New("private state DACL grants access to an untrusted identity")
		}
		readOnly := identity.String() == sid && (ace.Mask == windows.FILE_GENERIC_READ || ace.Mask == windows.GENERIC_READ)
		if ace.Mask != fileAllAccess && !readOnly {
			return errors.New("private state permits only full control, or explicit read-only private-input access")
		}
		currentUser = currentUser || identity.String() == sid
		if ace.Header.AceFlags == 0 && ace.Mask == fileAllAccess && !managed[identity.String()] {
			managed[identity.String()] = true
		} else {
			managed["invalid"] = true
		}
	}
	if currentUser {
		return nil
	}
	// Match the existing elevated read-only fallback for admin-managed inputs.
	if windows.GetCurrentProcessToken().IsElevated() &&
		(owner.String() == "S-1-5-18" || owner.String() == "S-1-5-32-544") &&
		control&windows.SE_DACL_PROTECTED != 0 && acl.AceCount == 2 &&
		len(managed) == 2 && managed["S-1-5-18"] && managed["S-1-5-32-544"] {
		return nil
	}
	return errors.New("private state DACL must grant the current user access")
}
