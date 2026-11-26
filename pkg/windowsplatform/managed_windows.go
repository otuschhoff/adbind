package windowsplatform

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ManagedDirectory keeps every ancestor open without delete sharing. Installer
// operations are relative to this handle, not a second pathname resolution.
type ManagedDirectory struct {
	handles []windows.Handle
	sid     string
}

// ServiceSID derives the restricted service SID for a valid service name.
func ServiceSID(name string) (string, error) {
	if name == "" || len(name) > 64 || strings.ContainsAny(name, `/\`+"\x00") {
		return "", errors.New("invalid service name")
	}
	text, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return "", fmt.Errorf("encode service name: %w", err)
	}
	var buffer [68]byte
	size := uint32(len(buffer))
	status, _, _ := windows.NewLazySystemDLL("ntdll.dll").NewProc("RtlCreateServiceSid").Call(
		uintptr(unsafe.Pointer(text)), uintptr(unsafe.Pointer(&buffer[0])), uintptr(unsafe.Pointer(&size)))
	if status != 0 {
		// NTSTATUS occupies only the low 32 bits of the syscall result.
		code := windows.NTStatus(status & 0xffffffff)
		return "", fmt.Errorf("derive service SID: %w", code)
	}
	sid := (*windows.SID)(unsafe.Pointer(&buffer[0]))
	if !sid.IsValid() {
		return "", errors.New("invalid service SID returned by Windows")
	}
	return sid.String(), nil
}

func managedDescriptor(sid string, directory, writable, executable bool) (*windows.SECURITY_DESCRIPTOR, error) {
	flags := ""
	if directory {
		flags = "OICI"
	}
	sddl := "O:BAD:P(A;" + flags + ";FA;;;SY)(A;" + flags + ";FA;;;BA)"
	if sid == "" {
		return parseManagedDescriptor(sddl)
	}
	parsed, err := windows.StringToSid(sid)
	if err != nil || !parsed.IsValid() || !strings.HasPrefix(sid, "S-1-5-80-") {
		return nil, errors.Join(errors.New("managed access requires a service SID"), err)
	}
	access := "FR"
	if directory || executable {
		access = "0x1200a9"
	}
	if writable {
		access = "FA"
	}
	return parseManagedDescriptor(sddl + "(A;" + flags + ";" + access + ";;;" + sid + ")")
}

func parseManagedDescriptor(sddl string) (*windows.SECURITY_DESCRIPTOR, error) {
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("build managed object security descriptor: %w", err)
	}
	return descriptor, nil
}

// ValidateManagedHandle verifies type, link, owner, and DACL policy on an open handle.
func ValidateManagedHandle(handle windows.Handle, sid string, directory, writable bool) error {
	return validateManagedHandle(handle, sid, directory, writable, false)
}

func validateManagedHandle(handle windows.Handle, sid string, directory, writable, executable bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return fmt.Errorf("query managed object attributes: %w", err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		!directory && info.NumberOfLinks != 1 {
		return errors.New("managed objects require real directories or single-link regular files")
	}
	want, err := managedDescriptor(sid, directory, writable, executable)
	if err != nil {
		return err
	}
	actual, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read managed object security descriptor: %w", err)
	}
	owner, _, err := actual.Owner()
	if err != nil || owner == nil || owner.String() != "S-1-5-32-544" && owner.String() != "S-1-5-18" {
		return errors.Join(errors.New("managed owner must be Administrators or SYSTEM"), err)
	}
	control, _, err := actual.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.Join(errors.New("managed objects require protected DACLs"), err)
	}
	acl, _, err := actual.DACL()
	if err != nil {
		return fmt.Errorf("read managed object DACL: %w", err)
	}
	expected, _, err := want.DACL()
	if err != nil {
		return fmt.Errorf("read expected managed object DACL: %w", err)
	}
	return compareManagedGrants(acl, expected)
}

func compareManagedGrants(acl, expected *windows.ACL) error {
	if acl == nil || expected == nil || acl.AceCount != expected.AceCount {
		return errors.New("managed DACL must contain exactly the expected explicit grants")
	}
	seen := make(map[string]bool, int(expected.AceCount))
	for i := uint32(0); i < uint32(expected.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return fmt.Errorf("read managed object ACE: %w", err)
		}
		if ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("managed DACL contains an unexpected ACE")
		}
		identity := allowedACESID(ace)
		if !identity.IsValid() || seen[identity.String()] {
			return errors.New("managed DACL contains an invalid or duplicate identity")
		}
		seen[identity.String()] = true
		if err := matchManagedGrant(expected, ace, identity); err != nil {
			return err
		}
	}
	return nil
}

func matchManagedGrant(expected *windows.ACL, ace *windows.ACCESS_ALLOWED_ACE, identity *windows.SID) error {
	matched := false
	for j := uint32(0); j < uint32(expected.AceCount); j++ {
		var other *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(expected, j, &other); err != nil {
			return fmt.Errorf("read expected managed object ACE: %w", err)
		}
		if other == nil {
			return errors.New("expected managed object ACE is unavailable")
		}
		otherSID := allowedACESID(other)
		matched = matched || identity.Equals(otherSID) && ace.Mask == other.Mask && ace.Header.AceFlags == other.Header.AceFlags
	}
	if !matched {
		return errors.New("managed access differs from the least-privilege policy")
	}
	return nil
}

// An ACCESS_ALLOWED_ACE stores its variable-length SID inline at SidStart.
func allowedACESID(ace *windows.ACCESS_ALLOWED_ACE) *windows.SID {
	return (*windows.SID)(unsafe.Pointer(&ace.SidStart))
}

// OpenManagedDirectory never repairs existing ACLs. created contains only
// directories exclusively created by this call, including on partial failure.
func OpenManagedDirectory(path, sid string, writable, create bool) (*ManagedDirectory, []string, error) {
	if sid == "" {
		return nil, nil, errors.New("managed service access requires an explicit service SID")
	}
	return openManagedDirectory(path, sid, writable, create)
}

// OpenAdminDirectory anchors publication inputs accessible only to SYSTEM and
// Administrators, without granting a service or interactive user access.
func OpenAdminDirectory(path string, create bool) (*ManagedDirectory, []string, error) {
	return openManagedDirectory(path, "", false, create)
}

func openManagedDirectory(path, sid string, writable, create bool) (_ *ManagedDirectory, _ []string, err error) {
	if validatePathErr := ValidateLocalPath(path); validatePathErr != nil {
		return nil, nil, validatePathErr
	}
	descriptor, err := managedDescriptor(sid, true, writable, false)
	if err != nil {
		return nil, nil, err
	}
	clean := filepath.Clean(path)
	root, err := windows.UTF16PtrFromString(clean[:3])
	if err != nil {
		return nil, nil, fmt.Errorf("encode managed directory volume root: %w", err)
	}
	handle, err := windows.CreateFile(root, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open managed directory volume root: %w", err)
	}
	dir := &ManagedDirectory{handles: []windows.Handle{handle}, sid: sid}
	defer func() {
		if err != nil {
			err = errors.Join(err, dir.Close())
		}
	}()
	created, err := dir.walk(clean, descriptor, create)
	if err != nil {
		return nil, created, err
	}
	if err := ValidateManagedHandle(dir.Handle(), sid, true, writable); err != nil {
		return nil, created, fmt.Errorf("managed directory policy: %w", err)
	}
	return dir, created, nil
}

func (d *ManagedDirectory) walk(clean string, descriptor *windows.SECURITY_DESCRIPTOR, create bool) ([]string, error) {
	var created []string
	current := clean[:3]
	parts := strings.Split(clean[3:], string(filepath.Separator))
	for index, part := range parts {
		current = filepath.Join(current, part)
		name, nameErr := windows.NewNTUnicodeString(part)
		if nameErr != nil {
			return created, fmt.Errorf("encode managed directory component: %w", nameErr)
		}
		attributes := windows.OBJECT_ATTRIBUTES{
			Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
			RootDirectory: d.Handle(), ObjectName: name, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
		}
		disposition := uint32(windows.FILE_OPEN)
		if create && index == len(parts)-1 {
			disposition = windows.FILE_OPEN_IF
			attributes.SecurityDescriptor = descriptor
		}
		var next windows.Handle
		var status windows.IO_STATUS_BLOCK
		openErr := windows.NtCreateFile(&next, windows.FILE_READ_ATTRIBUTES|windows.READ_CONTROL|windows.SYNCHRONIZE,
			&attributes, &status, nil, windows.FILE_ATTRIBUTE_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			disposition, windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
		if openErr != nil {
			return created, fmt.Errorf("open managed directory component: %w", openErr)
		}
		d.handles = append(d.handles, next)
		if status.Information == 2 { // FILE_CREATED
			created = append(created, current)
		}
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(next, &info); err != nil {
			return created, fmt.Errorf("query managed directory component attributes: %w", err)
		}
		if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return created, errors.New("managed directory traversal encountered a reparse point")
		}
	}
	return created, nil
}

// Handle returns the final directory handle owned by the anchored chain.
func (d *ManagedDirectory) Handle() windows.Handle { return d.handles[len(d.handles)-1] }

// Close releases every anchored handle in reverse traversal order.
func (d *ManagedDirectory) Close() error {
	var err error
	for _, handle := range slices.Backward(d.handles) {
		err = errors.Join(err, windows.CloseHandle(handle))
	}
	d.handles = nil
	return err
}

// OpenFile opens a simple child name relative to the anchored directory.
func (d *ManagedDirectory) OpenFile(name string, create, writable bool) (*os.File, error) {
	return d.openFile(name, create, writable, false)
}

// OpenExecutable opens a simple executable child with the required execute policy.
func (d *ManagedDirectory) OpenExecutable(name string, create bool) (*os.File, error) {
	return d.openFile(name, create, false, true)
}

func (d *ManagedDirectory) openFile(name string, create, writable, executable bool) (*os.File, error) {
	if name == "" || filepath.Base(name) != name || strings.ContainsAny(name, `\/:`) || deviceName(name) {
		return nil, errors.New("managed file name must be a simple local component")
	}
	text, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, fmt.Errorf("encode managed file name: %w", err)
	}
	attributes := windows.OBJECT_ATTRIBUTES{
		Length:        uint32(unsafe.Sizeof(windows.OBJECT_ATTRIBUTES{})),
		RootDirectory: d.Handle(), ObjectName: text, Attributes: windows.OBJ_CASE_INSENSITIVE | windows.OBJ_DONT_REPARSE,
	}
	disposition, access := uint32(windows.FILE_OPEN), uint32(windows.GENERIC_READ|windows.READ_CONTROL|windows.SYNCHRONIZE)
	if create {
		attributes.SecurityDescriptor, err = managedDescriptor(d.sid, false, writable, executable)
		if err != nil {
			return nil, err
		}
		disposition, access = windows.FILE_CREATE, access|windows.GENERIC_WRITE
	}
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, access, &attributes, &status, nil, windows.FILE_ATTRIBUTE_NORMAL,
		windows.FILE_SHARE_READ, disposition, windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
	if err != nil {
		return nil, fmt.Errorf("open managed file: %w", err)
	}
	if err := validateManagedHandle(handle, d.sid, false, writable, executable); err != nil {
		return nil, errors.Join(err, windows.CloseHandle(handle))
	}
	return os.NewFile(uintptr(handle), name), nil
}
