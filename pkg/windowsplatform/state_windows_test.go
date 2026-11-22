package windowsplatform_test

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func TestKnownFoldersIgnoreCallerEnvironment(t *testing.T) {
	before, err := windowsplatform.DefaultPaths()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ProgramData", `Z:\attacker-controlled`)
	t.Setenv("ProgramFiles", `Z:\attacker-controlled`)
	after, err := windowsplatform.DefaultPaths()
	if err != nil || after != before || after.Config == "" || after.Keytab == "" || after.InstallDir == "" {
		t.Fatal("caller environment redirected known-folder defaults", after, err)
	}
}

func TestPrivateStateExcludesDuplicateOwnersAndLeaksNoHandles(t *testing.T) {
	const helper = "ADBIND_WINDOWS_STATE_ACCOUNTING_CHILD"
	if os.Getenv(helper) != "1" {
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, executable, "-test.run=^TestPrivateStateExcludesDuplicateOwnersAndLeaksNoHandles$", "-test.count=1", "-test.v")
		cmd.Env = append(os.Environ(), helper+"=1")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("isolated private-state accounting failed: %v\n%s", err, output)
		}
		t.Logf("isolated private-state accounting:\n%s", output)
		return
	}
	root := filepath.Join(t.TempDir(), "private", "state")
	exercise := func() {
		owner, err := windowsplatform.OpenState(root)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if closeErr := owner.Close(); closeErr != nil {
				t.Errorf("close state fixture: %v", closeErr)
			}
		}()
		if duplicate, err := windowsplatform.OpenState(root); duplicate != nil || !errors.Is(err, windowsplatform.ErrAlreadyRunning) {
			t.Fatal("duplicate state owner accepted", err)
		}
		if err := os.Rename(root, root+"-replaced"); err == nil {
			t.Fatal("active state directory could be replaced")
		}
		if err := owner.Close(); err != nil {
			t.Fatal(err)
		}
		if err := owner.Close(); err != nil {
			t.Fatal("state close was not idempotent", err)
		}
		moved := root + "-closed"
		if err := os.Rename(root, moved); err != nil {
			t.Fatal("closed state retained its directory handle", err)
		}
		if err := os.Rename(moved, root); err != nil {
			t.Fatal(err)
		}
	}
	// Warm native DLL/runtime caches before checking repeated ownership cycles.
	for index := 0; index < 10; index++ {
		exercise()
	}
	runtime.GC()
	initial, err := stats.Process()
	if err != nil || initial.Handles == 0 || initial.RSSBytes == 0 {
		t.Fatal("native accounting unavailable", initial, err)
	}
	initialThreads, _ := runtime.ThreadCreateProfile(nil)
	for index := 0; index < 50; index++ {
		exercise()
	}
	final, err := stats.Process()
	finalThreads, _ := runtime.ThreadCreateProfile(nil)
	if err != nil || final.Handles > initial.Handles+2 {
		t.Fatal("private state leaked handles", initial.Handles, final.Handles, err, "runtime threads", initialThreads, finalThreads)
	}
	t.Logf("handles before/after 50 ownership cycles: %d/%d; runtime threads: %d/%d", initial.Handles, final.Handles, initialThreads, finalThreads)
}

func TestPrivateStateRejectsPermissiveACLWithoutRepair(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	if err := windowsplatform.PreparePrivateDirectory(root); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if setSecurityErr := windows.SetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); setSecurityErr != nil {
		t.Fatal(setSecurityErr)
	}
	before, err := windows.GetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if owner, openStateErr := windowsplatform.OpenState(root); owner != nil || openStateErr == nil {
		t.Fatal("permissive existing state accepted")
	}
	actual, err := windows.GetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil || actual.String() != before.String() {
		t.Fatal("unsafe existing permissions silently repaired", err)
	}
}

func TestLocalPathsRejectDevicesStreamsReparseAndNonregularInputs(t *testing.T) {
	for _, path := range []string{"relative", `C:relative`, `\\server\share\state`, `\\.\pipe\fixture`, `C:\state:stream`, `C:\NUL`, `C:\CON.txt`, `C:\COM1`, "C:\\LPT\u00b9", `C:\ambiguous.\state`, "C:\\bad\npath"} {
		if err := windowsplatform.ValidateLocalPath(path); err == nil {
			t.Fatal("unsafe path accepted", path)
		}
	}
	base := t.TempDir()
	target, link := filepath.Join(base, "target"), filepath.Join(base, "junction")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("create native junction: %v: %s", err, output)
	}
	if err := windowsplatform.ValidateLocalPath(filepath.Join(link, "state")); err == nil {
		t.Fatal("ancestor junction accepted")
	}
	if file, err := windowsplatform.OpenRegularFile(target); file != nil || err == nil {
		t.Fatal("directory accepted as regular input")
	}
	if file, err := windowsplatform.OpenRegularFile(link); file != nil || err == nil {
		t.Fatal("junction accepted as regular input")
	}
}
