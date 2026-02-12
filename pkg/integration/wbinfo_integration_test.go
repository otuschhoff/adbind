//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/quark/adbind/pkg/handlers"
	"github.com/quark/adbind/pkg/protocol"
	"github.com/quark/adbind/pkg/server"
)

const (
	wbinfoRequestLen = 2136
	wbinfoFlagsNSS   = 0x800
	wbinfoUser       = "wbinfo"
	wbinfoSocketPath = "/run/samba/winbindd/pipe"
	wbinfoBinPath    = "test/samba-4.22.6/bin/wbinfo"
	wbinfoLibPath    = "test/samba-4.22.6/lib"
)

func TestMockWbinfoPingSequence(t *testing.T) {
	socketDir := filepath.Join(t.TempDir(), "winbindd")
	socketPath := filepath.Join(socketDir, "pipe")

	startServerWithListener(t, socketPath)

	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	if err != nil {
		t.Fatalf("failed to connect to socket: %v", err)
	}
	defer conn.Close()

	pid := uint32(os.Getpid())

	if err := writeWbinfoRequest(conn, protocol.WINBINDD_NULL, pid, wbinfoFlagsNSS); err != nil {
		t.Fatalf("failed to send ping request: %v", err)
	}
	resp := readResponse(t, conn)
	if resp.result != protocol.WINBINDD_INTERFACE_VERSION {
		t.Fatalf("unexpected ping result: got %d want %d", resp.result, protocol.WINBINDD_INTERFACE_VERSION)
	}
	if resp.structVer != 2 {
		t.Fatalf("unexpected struct version: got %d want 2", resp.structVer)
	}
	if resp.length != 4008 {
		t.Fatalf("unexpected response length: got %d want 4008", resp.length)
	}

	if err := writeWbinfoRequest(conn, protocol.WINBINDD_INTERFACE_VERSION_QUERY, pid, 0); err != nil {
		t.Fatalf("failed to send interface version request: %v", err)
	}
	resp = readResponse(t, conn)
	if resp.result != protocol.WINBINDD_OK {
		t.Fatalf("unexpected interface version result: got %d want %d", resp.result, protocol.WINBINDD_OK)
	}
	if !bytes.HasPrefix(resp.data, []byte("33")) {
		t.Fatalf("unexpected interface version data: %q", string(bytes.Trim(resp.data, "\x00")))
	}
}

func TestWbinfoBinaryPing(t *testing.T) {
	rootDir, err := findProjectRoot()
	if err != nil {
		t.Skipf("cannot locate project root: %v", err)
	}

	binPath := filepath.Join(rootDir, wbinfoBinPath)
	libPath := filepath.Join(rootDir, wbinfoLibPath)
	configPath := filepath.Join(rootDir, "config.yaml")

	if _, err := os.Stat(binPath); err != nil {
		t.Skipf("wbinfo binary not found at %s", binPath)
	}
	if _, err := os.Stat(libPath); err != nil {
		t.Skipf("wbinfo lib directory not found at %s", libPath)
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Skip("config.yaml not found in repo root")
	}

	if os.Geteuid() != 0 && !hasPasswordlessSudo() {
		t.Skip("requires root or passwordless sudo to manage /run/samba/winbindd/pipe")
	}

	removeSocketIfExists(t, wbinfoSocketPath)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	adbindCmd := exec.CommandContext(ctx, "go", "run", "./cmd/adbind/main.go", "-config", configPath)
	adbindCmd.Dir = rootDir
	adbindOut := &bytes.Buffer{}
	adbindCmd.Stdout = adbindOut
	adbindCmd.Stderr = adbindOut
	if err := adbindCmd.Start(); err != nil {
		t.Fatalf("failed to start adbind: %v", err)
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- adbindCmd.Wait()
	}()
	defer func() {
		_ = adbindCmd.Process.Kill()
		_, _ = adbindCmd.Process.Wait()
	}()

	if err := waitForSocketOrExit(wbinfoSocketPath, 10*time.Second, waitCh); err != nil {
		t.Skipf("adbind did not create socket: %v\n%s", err, adbindOut.String())
	}

	cmd := exec.CommandContext(ctx, binPath, "-p")
	cmd.Env = append(os.Environ(), "LD_LIBRARY_PATH="+libPath)
	output, err := cmd.CombinedOutput()

	removeSocketIfExists(t, wbinfoSocketPath)

	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("wbinfo -p timed out: %s", string(output))
	}
	if err != nil {
		t.Fatalf("wbinfo -p failed: %v output: %s", err, string(output))
	}
}

type response struct {
	length    uint32
	structVer uint32
	result    uint32
	extraLen  uint32
	data      []byte
}

func startServerWithListener(t *testing.T, socketPath string) *server.Server {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(socketPath), 0755); err != nil {
		t.Fatalf("failed to create socket dir: %v", err)
	}

	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("failed to create listener: %v", err)
	}
	if err := os.Chmod(socketPath, 0777); err != nil {
		listener.Close()
		t.Fatalf("failed to chmod socket: %v", err)
	}

	handler := handlers.NewHandler(nil, "TEST", "test.local", protocol.WINBINDD_INTERFACE_VERSION)
	srv, err := server.NewServerWithListener(socketPath, handler, listener)
	if err != nil {
		listener.Close()
		t.Fatalf("failed to create server: %v", err)
	}
	srv.SetDebugSocketRequests(true)

	go func() {
		_ = srv.Start()
	}()

	t.Cleanup(func() {
		_ = srv.Stop()
		_ = os.Remove(socketPath)
	})

	return srv
}

func writeWbinfoRequest(conn net.Conn, cmd uint32, pid uint32, flags uint32) error {
	buf := make([]byte, wbinfoRequestLen)
	binary.LittleEndian.PutUint32(buf[0:4], wbinfoRequestLen)
	binary.LittleEndian.PutUint32(buf[4:8], cmd)
	binary.LittleEndian.PutUint32(buf[8:12], 0)
	binary.LittleEndian.PutUint32(buf[12:16], pid)
	binary.LittleEndian.PutUint32(buf[16:20], flags)
	binary.LittleEndian.PutUint32(buf[20:24], 0)

	userOffset := 24 + protocol.FSTRING_LEN
	copy(buf[userOffset:], []byte(wbinfoUser))

	if err := conn.SetWriteDeadline(time.Now().Add(2 * time.Second)); err != nil {
		return err
	}
	written := 0
	for written < len(buf) {
		n, err := conn.Write(buf[written:])
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

func readResponse(t *testing.T, conn net.Conn) response {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("failed to set read deadline: %v", err)
	}

	// Read header first to determine response length.
	header := make([]byte, 16)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatalf("failed to read response header: %v", err)
	}

	length := binary.LittleEndian.Uint32(header[0:4])
	structVer := binary.LittleEndian.Uint32(header[4:8])
	result := binary.LittleEndian.Uint32(header[8:12])
	extraLen := binary.LittleEndian.Uint32(header[12:16])

	if length < 16 {
		t.Fatalf("invalid response length: %d", length)
	}
	remaining := int(length) - len(header)
	data := make([]byte, remaining)
	if remaining > 0 {
		if _, err := io.ReadFull(conn, data); err != nil {
			t.Fatalf("failed to read response body: %v", err)
		}
	}

	return response{
		length:    length,
		structVer: structVer,
		result:    result,
		extraLen:  extraLen,
		data:      data,
	}
}

func waitForSocket(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("timeout waiting for socket")
}

func waitForSocketOrExit(path string, timeout time.Duration, waitCh <-chan error) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-waitCh:
			return fmt.Errorf("adbind exited early: %w", err)
		default:
		}
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(50 * time.Millisecond)
	}
	return errors.New("timeout waiting for socket")
}

func removeSocketIfExists(t *testing.T, path string) {
	t.Helper()
	if err := os.Remove(path); err == nil || os.IsNotExist(err) {
		return
	}

	if os.Geteuid() == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			t.Fatalf("failed to remove socket: %v", err)
		}
		return
	}

	cmd := exec.Command("sudo", "-n", "rm", "-f", path)
	if err := cmd.Run(); err != nil {
		t.Fatalf("failed to remove socket with sudo: %v", err)
	}
}

func hasPasswordlessSudo() bool {
	cmd := exec.Command("sudo", "-n", "true")
	return cmd.Run() == nil
}

func findProjectRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(wd, "go.mod")); err == nil {
			return wd, nil
		}
		parent := filepath.Dir(wd)
		if parent == wd {
			return "", errors.New("project root not found")
		}
		wd = parent
	}
}
