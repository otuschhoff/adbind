//go:build linux

package adbind

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestLinuxDaemonPublicationExcludesForkWhileWriting(t *testing.T) {
	root := openLinuxFixtureRoot(t, privateFixtureDirectory(t))
	path := filepath.Join(root.Name(), "publication")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Fatal(err)
	}
	reader, err := root.OpenFile("publication", os.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if readerCloseErr := reader.Close(); readerCloseErr != nil {
			t.Error("close publication reader", readerCloseErr)
		}
	})
	raw, err := reader.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var pipeSize uintptr
	var pipeErr syscall.Errno
	if err := raw.Control(func(fd uintptr) {
		pipeSize, _, pipeErr = syscall.Syscall(syscall.SYS_FCNTL, fd, syscall.F_SETPIPE_SZ, 4096)
	}); err != nil {
		t.Fatal(err)
	}
	if pipeErr != 0 {
		t.Fatal(pipeErr)
	}
	if err := reader.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	body := bytes.Repeat([]byte("x"), 2*int(pipeSize)+1)
	done := make(chan error, 1)
	go func() { done <- publishLinuxDaemon(path, body) }()
	got := make([]byte, len(body))
	// Reading one byte proves the writer is inside publication. More than a
	// pipe's capacity remains unwritten or unread, so it cannot have closed.
	if _, err := io.ReadFull(reader, got[:1]); err != nil {
		t.Fatal(err)
	}
	if syscall.ForkLock.TryLock() {
		syscall.ForkLock.Unlock()
		t.Error("executable publication allowed a concurrent fork")
	}
	if _, err := io.ReadFull(reader, got[1:]); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, body) {
		t.Fatal("publication changed executable bytes")
	}
}

func TestLinuxDaemonPublicationReleasesForkLockOnError(t *testing.T) {
	path := filepath.Join(privateFixtureDirectory(t), "absent", "adbind")
	if err := publishLinuxDaemon(path, []byte("not published")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("publication error = %v, want missing directory", err)
	}
	if !syscall.ForkLock.TryLock() {
		t.Fatal("failed publication retained the fork lock")
	}
	syscall.ForkLock.Unlock()
}

func TestLinuxDaemonPublicationInheritedWriterHelper(t *testing.T) {
	if os.Getenv("ADBIND_PUBLICATION_WRITER") != "1" {
		return
	}
	writer := os.NewFile(3, "inherited-executable-writer")
	t.Cleanup(func() {
		if err := writer.Close(); err != nil {
			t.Error("close inherited executable writer", err)
		}
	})
	if _, err := writer.Stat(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stdout.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(io.Discard, os.Stdin); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxDaemonPublicationInheritedWriterBlocksExec(t *testing.T) {
	binary := buildLinuxDaemon(t)
	root := openLinuxFixtureRoot(t, filepath.Dir(binary))
	name := filepath.Base(binary)
	reader, err := root.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if readerCloseErr := reader.Close(); readerCloseErr != nil {
			t.Error("close read-only executable owner", readerCloseErr)
		}
	})
	writer, err := root.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	writerClosed := false
	t.Cleanup(func() {
		if !writerClosed {
			if writerCloseErr := writer.Close(); writerCloseErr != nil {
				t.Error("close executable writer", writerCloseErr)
			}
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	// Execute the running test image even if the original path was replaced.
	holder := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestLinuxDaemonPublicationInheritedWriterHelper$")
	holder.Env = append(os.Environ(), "ADBIND_PUBLICATION_WRITER=1")
	holder.ExtraFiles = []*os.File{writer}
	input, err := holder.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	inputClosed := false
	t.Cleanup(func() {
		if !inputClosed {
			if inputCloseErr := input.Close(); inputCloseErr != nil {
				t.Error("close inherited writer input", inputCloseErr)
			}
		}
	})
	output, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var diagnostics bytes.Buffer
	holder.Stderr = &diagnostics
	if holderStartErr := holder.Start(); holderStartErr != nil {
		t.Fatal(holderStartErr)
	}
	waited := false
	t.Cleanup(func() {
		if !inputClosed {
			inputClosed = true
			if inputCloseErr := input.Close(); inputCloseErr != nil {
				t.Error("release inherited writer input", inputCloseErr)
			}
		}
		if !waited {
			if holderWaitErr := holder.Wait(); holderWaitErr != nil {
				t.Errorf("reap inherited writer: %v\n%s", holderWaitErr, diagnostics.Bytes())
			}
		}
	})
	err = writer.Close()
	writerClosed = true
	if err != nil {
		t.Fatal(err)
	}
	if _, readFullErr := io.ReadFull(output, make([]byte, 1)); readFullErr != nil {
		t.Fatalf("inherited writer readiness: %v", readFullErr)
	}
	blocked := exec.CommandContext(ctx, "./adbind", "--version")
	blocked.Dir = root.Name()
	if commandContextRunErr := blocked.Run(); !errors.Is(commandContextRunErr, syscall.ETXTBSY) {
		t.Fatalf("exec with only a child's writable owner = %v, want ETXTBSY", commandContextRunErr)
	}
	err = input.Close()
	inputClosed = true
	if err != nil {
		t.Fatal(err)
	}
	err = holder.Wait()
	waited = true
	if err != nil {
		t.Fatalf("release inherited writer: %v\n%s", err, diagnostics.Bytes())
	}
	// A read-only descriptor remains open; only writable ownership blocks exec.
	released := exec.CommandContext(ctx, "./adbind", "--version")
	released.Dir = root.Name()
	if output, err := released.CombinedOutput(); err != nil {
		t.Fatalf("exec after writable owner closed: %v\n%s", err, output)
	}
}
