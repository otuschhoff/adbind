package fileguard

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
	"unsafe"

	"golang.org/x/sys/windows"
)

func openPrivateInput(path string) (*os.File, error) {
	if err := validateLocalPath(path); err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the raw token query error.
	}
	if user == nil || user.User.Sid == nil {
		return nil, errors.New("current Windows user SID is unavailable")
	}
	handle, err := openAnchoredPrivateInput(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	if err := validatePrivateHandle(handle, user.User.Sid.String()); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), path), nil
}

func validateLocalPath(path string) error {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || !isDriveVolume(volume) {
		return errors.New("Windows paths must be absolute local-drive paths, not UNC or device paths") //nolint:staticcheck // Preserve the existing diagnostic.
	}
	if strings.ContainsAny(path[2:], ":\x00\r\n") {
		return errors.New("Windows paths cannot contain alternate streams or control characters") //nolint:staticcheck // Preserve the existing diagnostic.
	}
	clean := filepath.Clean(path)
	if len(clean) < 3 {
		return errors.New("Windows paths must be absolute local-drive paths, not UNC or device paths") //nolint:staticcheck // Preserve the existing diagnostic.
	}
	root, err := windows.UTF16PtrFromString(clean[:3])
	if err != nil {
		return err //nolint:wrapcheck // Preserve the raw path conversion error.
	}
	drive := windows.GetDriveType(root)
	if drive != windows.DRIVE_FIXED && drive != windows.DRIVE_RAMDISK {
		return errors.New("Windows private paths require a fixed local drive or RAM disk") //nolint:staticcheck // Preserve the existing diagnostic.
	}
	parts := strings.Split(clean[3:], string(filepath.Separator))
	for _, part := range parts {
		if part != "" && (strings.TrimRight(part, ". ") != part || deviceName(part)) {
			return errors.New("Windows paths cannot contain ambiguous or reserved device names") //nolint:staticcheck // Preserve the existing diagnostic.
		}
	}
	return checkPathAttributes(clean[:3], parts)
}

func isDriveVolume(volume string) bool {
	if len(volume) != 2 || volume[1] != ':' {
		return false
	}
	letter := volume[0]
	return (letter >= 'A' && letter <= 'Z') || (letter >= 'a' && letter <= 'z')
}

func checkPathAttributes(current string, parts []string) error {
	for _, part := range parts {
		current = filepath.Join(current, part)
		pointer, err := windows.UTF16PtrFromString(current)
		if err != nil {
			return err //nolint:wrapcheck // Preserve the raw path conversion error.
		}
		attributes, err := windows.GetFileAttributes(pointer)
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			break
		}
		if err != nil {
			return err //nolint:wrapcheck // Preserve the raw attribute lookup error.
		}
		if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("Windows paths cannot traverse reparse points") //nolint:staticcheck // Preserve the existing diagnostic.
		}
	}
	return nil
}

func deviceName(part string) bool {
	base, _, _ := strings.Cut(part, ".")
	name := strings.ToUpper(base)
	switch name {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	for _, prefix := range [...]string{"COM", "LPT"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok && rest != "" {
			r, size := utf8.DecodeRuneInString(rest)
			if size == len(rest) && strings.ContainsRune("123456789\u00b9\u00b2\u00b3", r) {
				return true
			}
		}
	}
	return false
}

func openAnchoredPrivateInput(path string) (windows.Handle, error) {
	clean := filepath.Clean(path)
	if len(clean) < 3 {
		return windows.InvalidHandle, errors.New("Windows paths must be absolute local-drive paths, not UNC or device paths") //nolint:staticcheck // Preserve the existing diagnostic.
	}
	root, err := windows.UTF16PtrFromString(clean[:3])
	if err != nil {
		return windows.InvalidHandle, err //nolint:wrapcheck // Preserve the raw root conversion error.
	}
	parent, err := windows.CreateFile(
		root,
		windows.FILE_TRAVERSE|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, err //nolint:wrapcheck // Preserve the raw root open error.
	}
	parts := strings.Split(clean[3:], string(filepath.Separator))
	for index, part := range parts {
		leaf := index == len(parts)-1
		handle, err := openPrivateComponent(parent, part, leaf)
		if err != nil {
			return windows.InvalidHandle, err
		}
		if leaf {
			if err := requireSinglePrivateLink(handle); err != nil {
				return windows.InvalidHandle, errors.Join(err, windows.CloseHandle(handle))
			}
			return handle, nil
		}
		parent = handle
	}
	return windows.InvalidHandle, errors.Join(errors.New("private input requires a file component"), windows.CloseHandle(parent))
}

// openPrivateComponent consumes parent, even on failure, and returns an owned child handle on success.
func openPrivateComponent(parent windows.Handle, part string, leaf bool) (windows.Handle, error) {
	name, err := windows.NewNTUnicodeString(part)
	if err != nil {
		return windows.InvalidHandle, errors.Join(err, windows.CloseHandle(parent))
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: parent,
		ObjectName:    name,
		Attributes:    windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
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
	openErr := windows.NtCreateFile(
		&handle, access, &attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL,
		share, windows.FILE_OPEN, options, 0, 0,
	)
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
	return handle, nil
}

func requireSinglePrivateLink(handle windows.Handle) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err //nolint:wrapcheck // Preserve the raw link query error in the joined cleanup result.
	}
	if info.NumberOfLinks != 1 {
		return errors.New("private input must have exactly one hard link")
	}
	return nil
}

func validatePrivateHandle(handle windows.Handle, sid string) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err //nolint:wrapcheck // Preserve the raw file information error.
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) != 0 {
		return errors.New("private state must not use reparse points or unexpected file types")
	}
	descriptor, err := windows.GetSecurityInfo(
		handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return err //nolint:wrapcheck // Preserve the raw security information error.
	}
	if descriptor == nil {
		return errors.New("private state security descriptor is unavailable")
	}
	owner, _, err := descriptor.Owner()
	if err != nil || owner == nil {
		return errors.Join(errors.New("private state owner is unavailable"), err)
	}
	ownerSID := owner.String()
	if !trustedPrivateSID(ownerSID, sid) {
		return errors.New("private state owner is not the current user, SYSTEM or Administrators")
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return err //nolint:wrapcheck // Preserve the raw descriptor control error.
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 || acl.AceCount > maxPrivateDACLACEs {
		return errors.Join(errors.New("private state requires a bounded non-null DACL"), err)
	}
	return validatePrivateDACL(acl, ownerSID, sid, control)
}

const (
	systemSID          = "S-1-5-18"
	administratorsSID  = "S-1-5-32-544"
	maxPrivateDACLACEs = 16
	fileAllAccess      = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff
)

func trustedPrivateSID(identity, sid string) bool {
	return identity == sid || identity == systemSID || identity == administratorsSID
}

func validatePrivateDACL(acl *windows.ACL, ownerSID, sid string, control windows.SECURITY_DESCRIPTOR_CONTROL) error {
	currentUser := false
	managed := make(map[string]bool, acl.AceCount)
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, index, &ace); err != nil {
			return err //nolint:wrapcheck // Preserve the raw ACE lookup error.
		}
		if ace == nil {
			return errors.New("private state DACL entry is unavailable")
		}
		identity, err := validatePrivateACE(ace, sid)
		if err != nil {
			return err
		}
		currentUser = currentUser || identity == sid
		if ace.Header.AceFlags == 0 && ace.Mask == fileAllAccess && !managed[identity] {
			managed[identity] = true
		} else {
			managed["invalid"] = true
		}
	}
	if currentUser || isElevatedManagedDACL(acl.AceCount, ownerSID, control, managed) {
		return nil
	}
	return errors.New("private state DACL must grant the current user access")
}

func isElevatedManagedDACL(aceCount uint16, ownerSID string, control windows.SECURITY_DESCRIPTOR_CONTROL, managed map[string]bool) bool {
	// Match the existing elevated read-only fallback for admin-managed inputs.
	return windows.GetCurrentProcessToken().IsElevated() &&
		(ownerSID == systemSID || ownerSID == administratorsSID) &&
		control&windows.SE_DACL_PROTECTED != 0 && aceCount == 2 &&
		len(managed) == 2 && managed[systemSID] && managed[administratorsSID]
}

func validatePrivateACE(ace *windows.ACCESS_ALLOWED_ACE, sid string) (string, error) {
	if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return "", errors.New("private state permits only explicit allow grants to trusted identities")
	}
	if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
		return "", errors.New("private state cannot use inherit-only access grants")
	}
	identity := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- The Windows ACE layout stores the inline SID at SidStart.
	if !identity.IsValid() {
		return "", errors.New("private state DACL grants access to an untrusted identity")
	}
	identitySID := identity.String()
	if !trustedPrivateSID(identitySID, sid) {
		return "", errors.New("private state DACL grants access to an untrusted identity")
	}
	readOnly := identitySID == sid && (ace.Mask == windows.FILE_GENERIC_READ || ace.Mask == windows.GENERIC_READ)
	if ace.Mask != fileAllAccess && !readOnly {
		return "", errors.New("private state permits only full control, or explicit read-only private-input access")
	}
	return identitySID, nil
}
