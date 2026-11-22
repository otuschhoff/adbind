package windowsplatform_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func setFileDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateInputsRejectHardLinksAndAncestorReparse(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	if err := windowsplatform.PreparePrivateDirectory(root); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "input")
	file, err := windowsplatform.OpenPrivateFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "hardlink")
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	if input, err := windowsplatform.OpenPrivateFile(path, false); input != nil || err == nil {
		t.Fatal("hard-linked private input accepted", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	t.Run("ancestor-reparse", func(t *testing.T) {
		alias := filepath.Join(t.TempDir(), "linked")
		if err := os.Symlink(root, alias); err != nil {
			if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
				t.Skip("ancestor symlink fixture requires native symlink privilege")
			}
			t.Fatal(err)
		}
		if input, err := windowsplatform.OpenPrivateFile(filepath.Join(alias, "input"), false); input != nil || err == nil {
			t.Fatal("private input below a reparse ancestor accepted", err)
		}
	})
}

func TestPrivateFileExclusiveCreationReadOnlyInputAndUnsafeACL(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "private")
	if err := windowsplatform.PreparePrivateDirectory(root); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "key.pem")
	file, err := windowsplatform.OpenPrivateFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, writeFileErr := file.Write([]byte("synthetic-private-input")); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	if closeFileErr := file.Close(); closeFileErr != nil {
		t.Fatal(closeFileErr)
	}
	if localFile, openExistingErr := windowsplatform.OpenPrivateFile(path, true); localFile != nil || !errors.Is(openExistingErr, os.ErrExist) {
		t.Fatal("private creation overwrote an existing identity", openExistingErr)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid.String()
	full := "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sid + ")"
	// Supplied keys may be read-only inputs in an ordinary configuration folder.
	destination := filepath.Join(base, "supplied-key.pem")
	if renameErr := os.Rename(path, destination); renameErr != nil {
		t.Fatal(renameErr)
	}
	path = destination
	defer setFileDACL(t, path, full)
	setFileDACL(t, path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;"+sid+")")
	file, err = windowsplatform.OpenPrivateFile(path, false)
	if err != nil {
		t.Fatal("read-only supplied key required writable/private parent", err)
	}
	if _, writeErr := file.Write([]byte("must-not-write")); writeErr == nil {
		t.Fatal("private input was opened for writing")
	}
	if closeErr := file.Close(); closeErr != nil {
		t.Fatal("close read-only private input fixture", closeErr)
	}
	setFileDACL(t, path, "D:P(A;;FA;;;WD)")
	before, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if file, openFileErr := windowsplatform.OpenPrivateFile(path, false); file != nil || openFileErr == nil {
		t.Fatal("world-readable private input accepted")
	}
	after, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || after.String() != before.String() {
		t.Fatal("unsafe supplied ACL was silently repaired", err)
	}
	missing := filepath.Join(base, "absent", "key.pem")
	if file, err := windowsplatform.OpenPrivateFile(missing, false); file != nil || err == nil {
		t.Fatal("missing private input accepted")
	}
	if _, err := os.Stat(filepath.Dir(missing)); !os.IsNotExist(err) {
		t.Fatal("read-only load created a parent directory", err)
	}
	if file, err := windowsplatform.OpenPrivateFile(root, false); file != nil || err == nil {
		t.Fatal("directory accepted as private input")
	}
}

func TestPrivateFileRepeatedOpenAndRejectionLeaksNoHandles(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	if err := windowsplatform.PreparePrivateDirectory(root); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "key.pem")
	file, err := windowsplatform.OpenPrivateFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := file.Close(); closeErr != nil {
		t.Fatal("close private input fixture", closeErr)
	}
	rejected := filepath.Join(root, "unsafe.pem")
	file, err = windowsplatform.OpenPrivateFile(rejected, true)
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := file.Close(); closeErr != nil {
		t.Fatal("close private input rejection fixture", closeErr)
	}
	setFileDACL(t, rejected, "D:P(A;;FA;;;WD)")
	cycle := func() {
		file, openFileErr := windowsplatform.OpenPrivateFile(path, false)
		if openFileErr != nil {
			t.Fatal(openFileErr)
		}
		if closeFileErr := file.Close(); closeFileErr != nil {
			t.Fatal(closeFileErr)
		}
		if file, openDirectoryErr := windowsplatform.OpenPrivateFile(root, false); file != nil || openDirectoryErr == nil {
			t.Fatal("unexpected file type accepted")
		}
		if file, openRejectedErr := windowsplatform.OpenPrivateFile(rejected, false); file != nil || openRejectedErr == nil {
			t.Fatal("unsafe file accepted")
		}
		// Opens omit FILE_SHARE_DELETE. Renaming both files proves that accepted
		// and rejected opens released their own handles, independently of Go's
		// process-wide runtime event/thread handle growth.
		for _, candidate := range []string{path, rejected} {
			moved := candidate + "-moved"
			if renameCandidateErr := os.Rename(candidate, moved); renameCandidateErr != nil {
				t.Fatal("private file handle survived close/rejection", renameCandidateErr)
			}
			if restoreCandidateErr := os.Rename(moved, candidate); restoreCandidateErr != nil {
				t.Fatal(restoreCandidateErr)
			}
		}
	}
	for range 10 {
		cycle()
	}
	initial, err := stats.Process()
	if err != nil || initial.Handles == 0 {
		t.Fatal(err)
	}
	for range 50 {
		cycle()
	}
	final, err := stats.Process()
	if err != nil {
		t.Fatal("native process accounting failed", err)
	}
	t.Logf("handles before/after 50 private-file open/rejection cycles: %d/%d", initial.Handles, final.Handles)
}

func TestPrivateWritableFileRestartExclusiveOwnerAndACL(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	path := filepath.Join(root, "log.jsonl")
	file, err := windowsplatform.OpenPrivateWritableFile(path, true)
	if err != nil {
		t.Fatal(err)
	}
	if closeFileErr := file.Close(); closeFileErr != nil {
		t.Fatal(closeFileErr)
	}
	file, err = windowsplatform.OpenPrivateWritableFile(path, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write([]byte("synthetic log")); err != nil {
		t.Fatal("restart owner could not write", err)
	}
	if second, err := windowsplatform.OpenPrivateWritableFile(path, false); err == nil {
		if closeErr := second.Close(); closeErr != nil {
			t.Error("close unexpected second file owner", closeErr)
		}
		t.Fatal("exclusive file owner bypassed")
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	setFileDACL(t, path, "D:P(A;;FA;;;WD)")
	if file, err := windowsplatform.OpenPrivateWritableFile(path, false); err == nil {
		if closeErr := file.Close(); closeErr != nil {
			t.Error("close unexpectedly accepted unsafe log file", closeErr)
		}
		t.Fatal("unsafe existing log ACL accepted")
	}
}
