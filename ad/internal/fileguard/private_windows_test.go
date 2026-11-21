package fileguard

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func setDACL(t *testing.T, path, policy string) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString(policy)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsPrivateReadOnlyAndUnsafeACL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "private")
	if err := os.WriteFile(path, []byte("private fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	full := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid + ")"
	defer setDACL(t, path, full)
	setDACL(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+sid+")")
	body, err := ReadPrivateFile(path, 15)
	if err != nil || string(body) != "private fixture" {
		t.Fatal("private read-only input rejected", string(body), err)
	}
	file, err := OpenPrivateInput(path)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write([]byte("must not write"))
	closeErr := file.Close()
	if writeErr == nil || closeErr != nil {
		t.Fatal("read-only handle contract", writeErr, closeErr)
	}
	if body, readErr := ReadPrivateFile(path, 1); readErr == nil || body != nil {
		t.Fatal("unbounded input accepted", body, readErr)
	}
	setDACL(t, path, full)
	link := path + ".hardlink"
	if linkErr := os.Link(path, link); linkErr != nil {
		t.Fatal(linkErr)
	}
	if body, readErr := ReadPrivateFile(path, 100); readErr == nil || body != nil {
		t.Fatal("hard-linked input accepted", body, readErr)
	}
	if removeErr := os.Remove(link); removeErr != nil {
		t.Fatal(removeErr)
	}
	setDACL(t, path, "D:P(A;;FA;;;WD)")
	before, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if body, readErr := ReadPrivateFile(path, 100); readErr == nil || body != nil {
		t.Fatal("world-readable input accepted", body, readErr)
	}
	after, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || before.String() != after.String() {
		t.Fatal("read modified unsafe ACL", err)
	}
	missing := filepath.Join(filepath.Dir(path), "absent", "private")
	if body, err := ReadPrivateFile(missing, 100); err == nil || body != nil {
		t.Fatal("missing input accepted", body, err)
	}
	if _, err := os.Stat(filepath.Dir(missing)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("read created parent directory", err)
	}
}

func TestWindowsPrivateInputRejectsAncestorReparse(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "private")
	if err := os.WriteFile(path, []byte("private fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
			t.Skip("symlink fixture requires native privilege")
		}
		t.Fatal(err)
	}
	if body, err := ReadPrivateFile(filepath.Join(alias, "private"), 100); err == nil || body != nil {
		t.Fatal("ancestor reparse input accepted", body, err)
	}
}

func TestWindowsPrivateInputRejectsNonLocalPaths(t *testing.T) {
	for _, path := range []string{"relative", `\\server\share\private`, `\\?\C:\private`, `C:\private:stream`, "C:\\private\x00"} {
		if _, err := OpenPrivateInput(path); err == nil {
			t.Fatal("invalid Windows path accepted", path)
		}
	}
}
