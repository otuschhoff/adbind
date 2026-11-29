package windowsplatform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const fileAllAccess windows.ACCESS_MASK = windows.STANDARD_RIGHTS_REQUIRED | windows.SYNCHRONIZE | 0x1ff

// StateLock owns the private state directory and its exclusive instance lock.
type StateLock struct {
	directory windows.Handle
	lock      windows.Handle
	once      sync.Once
	err       error
}

func currentSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("read process token user: %w", err)
	}
	return user.User.Sid.String(), nil
}

func privateDirectory(path string) (windows.Handle, error) {
	if err := ValidateLocalPath(path); err != nil {
		return windows.InvalidHandle, err
	}
	sid, err := currentSID()
	if err != nil {
		return windows.InvalidHandle, err
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sid + ")")
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("build state directory security descriptor: %w", err)
	}
	security := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: descriptor}
	clean := filepath.Clean(path)
	current := clean[:3]
	for part := range strings.SplitSeq(clean[3:], string(filepath.Separator)) {
		if part == "" {
			continue
		}
		current = filepath.Join(current, part)
		if componentErr := ensureStateDirectoryComponent(current, &security); componentErr != nil {
			return windows.InvalidHandle, componentErr
		}
	}
	pointer, err := windows.UTF16PtrFromString(clean)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("encode state directory path: %w", err)
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return windows.InvalidHandle, fmt.Errorf("open state directory: %w", err)
	}
	if err := validatePrivateHandle(handle, sid, true); err != nil {
		return windows.InvalidHandle, errors.Join(err, windows.CloseHandle(handle))
	}
	return handle, nil
}

func ensureStateDirectoryComponent(path string, security *windows.SecurityAttributes) error {
	pointer, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode state directory component: %w", err)
	}
	if createErr := windows.CreateDirectory(pointer, security); createErr != nil && !errors.Is(createErr, windows.ERROR_ALREADY_EXISTS) {
		return fmt.Errorf("create state directory component: %w", createErr)
	}
	attributes, err := windows.GetFileAttributes(pointer)
	if err != nil || attributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.Join(errors.New("state path must contain only real directories"), err)
	}
	return nil
}

func validatePrivateHandle(handle windows.Handle, sid string, directory bool) error {
	return validatePrivateHandleAccess(handle, sid, directory, false)
}

func validatePrivateHandleAccess(handle windows.Handle, sid string, directory, allowReadOnly bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("query state object attributes: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return errors.New("private state must not use reparse points or unexpected file types")
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read state object security descriptor: %w", err)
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
		return fmt.Errorf("read state security descriptor control flags: %w", err)
	}
	if directory && control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("private state directory requires a protected DACL; inherited permissions are not accepted")
	}
	acl, _, err := descriptor.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 || acl.AceCount > 16 {
		return errors.Join(errors.New("private state requires a bounded non-null DACL"), err)
	}
	currentUser, err := validatePrivateGrants(acl, sid, directory, allowReadOnly, trusted)
	if err != nil {
		return err
	}
	return requirePrivateUserGrant(handle, directory, currentUser)
}

func requirePrivateUserGrant(handle windows.Handle, directory, currentUser bool) error {
	if currentUser {
		return nil
	}
	if !directory && windows.GetCurrentProcessToken().IsElevated() {
		return validateManagedHandle(handle, "", false, false, false)
	}
	return errors.New("private state DACL must grant the current user access")
}

func validatePrivateGrants(acl *windows.ACL, sid string, directory, allowReadOnly bool, trusted func(string) bool) (bool, error) {
	currentUser := false
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, index, &ace); err != nil {
			return false, fmt.Errorf("read state object ACE: %w", err)
		}
		grant, err := validatePrivateGrant(ace, sid, directory, allowReadOnly, trusted)
		if err != nil {
			return false, err
		}
		currentUser = currentUser || grant
	}
	return currentUser, nil
}

func validatePrivateGrant(ace *windows.ACCESS_ALLOWED_ACE, sid string, directory, allowReadOnly bool, trusted func(string) bool) (bool, error) {
	if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
		return false, errors.New("private state permits only explicit allow grants to trusted identities")
	}
	if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
		return false, errors.New("private state cannot use inherit-only access grants")
	}
	identity := allowedACESID(ace)
	if !identity.IsValid() || !trusted(identity.String()) {
		return false, errors.New("private state DACL grants access to an untrusted identity")
	}
	currentUser := identity.String() == sid
	readOnly := allowReadOnly && !directory && currentUser && (ace.Mask == windows.FILE_GENERIC_READ || ace.Mask == windows.GENERIC_READ)
	if ace.Mask != fileAllAccess && !readOnly {
		return false, errors.New("private state permits only full control, or explicit read-only private-input access")
	}
	const inherit = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	if directory && ace.Header.AceFlags&inherit != inherit {
		return false, errors.New("private state permissions must inherit to files and directories")
	}
	return currentUser, nil
}

// PreparePrivateDirectory creates or validates a private state directory.
func PreparePrivateDirectory(path string) error {
	handle, err := privateDirectory(path)
	if err != nil {
		return err
	}
	if closeErr := windows.CloseHandle(handle); closeErr != nil {
		return fmt.Errorf("close private directory handle: %w", closeErr)
	}
	return nil
}

// OpenState exclusively owns a validated private instance lock.
func OpenState(path string) (*StateLock, error) {
	directory, err := privateDirectory(path)
	if err != nil {
		return nil, fmt.Errorf("private state directory: %w", err)
	}
	fail := func(err error) (*StateLock, error) { return nil, errors.Join(err, windows.CloseHandle(directory)) }
	name, err := windows.NewNTUnicodeString("instance.lock")
	if err != nil {
		return fail(err)
	}
	// Anchor the lock in the validated directory, not a second pathname lookup.
	attributes := windows.OBJECT_ATTRIBUTES{
		Length: uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})), RootDirectory: directory,
		ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, windows.GENERIC_READ|windows.GENERIC_WRITE|windows.READ_CONTROL|windows.SYNCHRONIZE, &attributes, &status,
		nil, windows.FILE_ATTRIBUTE_NORMAL, 0, windows.FILE_OPEN_IF, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if errors.Is(err, windows.STATUS_SHARING_VIOLATION) {
		return fail(ErrAlreadyRunning)
	}
	if err != nil {
		return fail(fmt.Errorf("open state instance lock: %w", err))
	}
	sid, err := currentSID()
	if err == nil {
		err = validatePrivateHandle(handle, sid, false)
	}
	if err != nil {
		return fail(errors.Join(err, windows.CloseHandle(handle)))
	}
	return &StateLock{directory: directory, lock: handle}, nil
}

// Close releases the lock and directory handles at most once.
func (s *StateLock) Close() error {
	s.once.Do(func() { s.err = errors.Join(windows.CloseHandle(s.lock), windows.CloseHandle(s.directory)) })
	return s.err
}

// OpenRegularFile opens an existing validated regular file without following reparses.
func OpenRegularFile(path string) (*os.File, error) {
	if err := ValidateLocalPath(path); err != nil {
		return nil, err
	}
	pointer, err := windows.UTF16PtrFromString(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("encode private input path: %w", err)
	}
	handle, err := windows.CreateFile(pointer, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, fmt.Errorf("open private input file: %w", err)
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
