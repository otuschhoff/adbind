package servicelog

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestNativeReadDriveRootAndWriterSharing(t *testing.T) {
	dir := testDir(t)
	root := filepath.VolumeName(dir) + string(filepath.Separator)
	rootReader, err := openRead(root, true)
	if err != nil {
		t.Fatalf("legitimate drive root refused: %v", err)
	}
	if rootCloseErr := rootReader.Close(); rootCloseErr != nil {
		t.Fatal(rootCloseErr)
	}
	path := filepath.Join(dir, "active.jsonl")
	text, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	writer, err := windows.CreateFile(text, windows.GENERIC_READ|windows.GENERIC_WRITE,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if writer != 0 {
			if closeHandleErr := windows.CloseHandle(writer); closeHandleErr != nil {
				t.Error(closeHandleErr)
			}
		}
	}()
	reader, err := openRead(path, false)
	if err != nil {
		t.Fatalf("read handle did not coexist with writer: %v", err)
	}
	defer closeReadFixture(t, reader)
	var written uint32
	if err := windows.WriteFile(writer, []byte("data"), &written, nil); err != nil || written != 4 {
		t.Fatalf("reader blocked writer: %d %v", written, err)
	}
	if err := os.Rename(path, filepath.Join(dir, "rotated.jsonl")); err != nil {
		t.Fatalf("reader blocked rotation: %v", err)
	}
	if err := windows.CloseHandle(writer); err != nil {
		t.Fatal(err)
	}
	writer = 0
}

func TestNativeReadRejectsHardlinksAndReparseAncestors(t *testing.T) {
	dir := testDir(t)
	path := filepath.Join(dir, "target.jsonl")
	writeEvents(t, path, false, testEvent("fixture"))
	hardlink := filepath.Join(dir, "hardlink.jsonl")
	if err := os.Link(path, hardlink); err != nil {
		t.Fatal(err)
	}
	if reader, err := openRead(hardlink, false); !errors.Is(err, ErrUnsafe) {
		if reader != nil {
			closeReadFixture(t, reader)
		}
		t.Fatalf("hardlink accepted: %v", err)
	}
	if err := os.Remove(hardlink); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "linked-dir")
	if err := os.Symlink(dir, link); err != nil {
		// Non-elevated Windows without Developer Mode cannot create symlinks.
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
			t.Skipf("hardlink protection passed; reparse fixture needs symlink privilege: %v", err)
		}
		t.Fatal(err)
	}
	if reader, err := openRead(filepath.Join(link, filepath.Base(path)), false); !errors.Is(err, ErrUnsafe) {
		if reader != nil {
			closeReadFixture(t, reader)
		}
		t.Fatalf("ancestor reparse point accepted: %v", err)
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if reader, err := openRead(link, false); !errors.Is(err, ErrUnsafe) {
		if reader != nil {
			closeReadFixture(t, reader)
		}
		t.Fatalf("file reparse point accepted: %v", err)
	}
}

func closeReadFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Error(err)
	}
}
