package windowsplatform_test

import (
	"context"
	"encoding/binary"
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
		// #nosec G204 -- Re-execute only the current test binary with a fixed selector.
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
	const cycles = 50
	for index := 0; index < cycles; index++ {
		exercise()
	}
	runtime.GC()
	final, err := stats.Process()
	finalThreads, _ := runtime.ThreadCreateProfile(nil)
	// Allow bounded O(1) background runtime/race-detector handle drift on
	// Windows CI runners while still catching any per-cycle handle leak (>=50).
	const maxHandleDrift = 16
	if err != nil || final.Handles > initial.Handles+maxHandleDrift {
		t.Fatal("private state leaked handles", initial.Handles, final.Handles, err, "runtime threads", initialThreads, finalThreads)
	}
	t.Logf("handles before/after %d ownership cycles: %d/%d; runtime threads: %d/%d", cycles, initial.Handles, final.Handles, initialThreads, finalThreads)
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
	if err := createFixtureJunction(link, target); err != nil {
		t.Fatalf("create native junction: %v", err)
	}
	const marker = "junction target"
	if err := os.WriteFile(filepath.Join(target, "marker"), []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	junction, err := os.OpenRoot(link)
	if err != nil {
		t.Fatal(err)
	}
	data, readErr := junction.ReadFile("marker")
	if err := errors.Join(readErr, junction.Close()); err != nil || string(data) != marker {
		t.Fatalf("fixture junction does not resolve to its target: %v", err)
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

func TestOpenRegularFilePreservesMissingPath(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.conf")
	file, err := windowsplatform.OpenRegularFile(path)
	if file != nil {
		t.Fatalf("opened missing file: %v", file.Close())
	}
	pathErr, ok := errors.AsType[*os.PathError](err)
	if !ok || pathErr.Op != "open" || pathErr.Path != path {
		t.Fatalf("expected open PathError for %q, got %T: %v", path, err, err)
	}
	if !errors.Is(err, os.ErrNotExist) || !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		t.Fatalf("missing file error lost its Windows cause: %v", err)
	}
}

func createFixtureJunction(link, target string) (err error) {
	substitute, err := windows.UTF16FromString(`\??\` + target)
	if err != nil {
		return err
	}
	printName, err := windows.UTF16FromString(target)
	if err != nil {
		return err
	}
	// The mount-point payload starts with four uint16 fields: byte offset and
	// length for each path. The path lengths exclude their trailing NULs.
	const headerSize, mountPointHeaderSize = 8, 8
	substituteUnits, printUnits := len(substitute), len(printName)
	const maxPathUnits = (windows.MAXIMUM_REPARSE_DATA_BUFFER_SIZE - headerSize - mountPointHeaderSize) / 2
	if substituteUnits < 1 || substituteUnits > maxPathUnits || printUnits < 1 || printUnits > maxPathUnits {
		return errors.New("fixture junction path exceeds Windows reparse buffer limit")
	}
	if substituteUnits+printUnits > maxPathUnits {
		return errors.New("fixture junction paths exceed Windows reparse buffer limit")
	}
	substituteSize, printSize := 2*uint16(substituteUnits), 2*uint16(printUnits)
	payloadSize := mountPointHeaderSize + substituteSize + printSize
	wire := make([]byte, headerSize+mountPointHeaderSize, headerSize+payloadSize)
	binary.LittleEndian.PutUint32(wire[0:4], windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(wire[4:6], payloadSize)
	binary.LittleEndian.PutUint16(wire[10:12], substituteSize-2)
	binary.LittleEndian.PutUint16(wire[12:14], substituteSize)
	binary.LittleEndian.PutUint16(wire[14:16], printSize-2)
	for _, units := range [][]uint16{substitute, printName} {
		for _, unit := range units {
			wire = binary.LittleEndian.AppendUint16(wire, unit)
		}
	}
	if mkdirErr := os.Mkdir(link, 0o700); mkdirErr != nil {
		return mkdirErr
	}
	path, err := windows.UTF16PtrFromString(link)
	if err != nil {
		return err
	}
	directory, err := windows.CreateFile(
		path,
		windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, windows.CloseHandle(directory)) }()
	var used uint32
	return windows.DeviceIoControl(
		directory,
		windows.FSCTL_SET_REPARSE_POINT,
		&wire[0],
		uint32(headerSize+payloadSize),
		nil,
		0,
		&used,
		nil,
	)
}
