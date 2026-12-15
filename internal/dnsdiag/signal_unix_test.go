//go:build unix

package dnsdiag

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/internal/diagsignal"
	"github.com/otuschhoff/adbind/internal/nettest"
)

func runSignalDiagnostic(cmd *cobra.Command) int {
	return diagsignal.Run(func(ctx context.Context) int { return diagnosticExitCode(ctx, cmd) })
}

func TestDNSDiagnosticSignalHelper(t *testing.T) {
	if os.Getenv("DNSDIAG_SIGNAL_HELPER") != "1" {
		return
	}
	cmd := newDiagnosticCommand(nil, func() []string { return nil })
	for i, arg := range os.Args {
		if arg == "--" {
			cmd.SetArgs(os.Args[i+1:])
			os.Exit(runSignalDiagnostic(cmd))
		}
	}
	t.Fatal("missing subprocess diagnostic arguments")
}

func TestDNSDiagnosticSignalDrainsTCP(t *testing.T) {
	t.Parallel()
	tcp, udp := nettest.ListenPair(t)
	listener, ok := tcp.(*net.TCPListener)
	if !ok {
		t.Fatal("expected TCP listener")
	}
	if deadlineErr := listener.SetDeadline(time.Now().Add(4 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	if deadlineErr := udp.SetDeadline(time.Now().Add(4 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	//nolint:gosec // Re-exec the test binary with a test-created config and private peer.
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDNSDiagnosticSignalHelper$", "--",
		"live-test", "-c", testConfig(t), "--bootstrap-dns", udp.LocalAddr().String(), "--all-dc=192.0.2.1")
	child.Env = append(os.Environ(), "DNSDIAG_SIGNAL_HELPER=1")
	var output bytes.Buffer
	child.Stdout, child.Stderr = &output, &output
	if startErr := child.Start(); startErr != nil {
		t.Fatal(startErr)
	}
	waited := false
	t.Cleanup(func() {
		if !waited {
			cancel()
			if waitErr := child.Wait(); waitErr != nil {
				t.Logf("cleaned up child: %v", waitErr)
			}
		}
	})
	if replyErr := answerQuery(udp, srvName("_ldap", "home.test"), true); replyErr != nil {
		t.Fatal(replyErr)
	}
	conn, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	waitForTCPQuery(t, conn)
	if signalErr := child.Process.Signal(syscall.SIGTERM); signalErr != nil {
		t.Fatal(signalErr)
	}
	var b [1]byte
	if _, readErr := conn.Read(b[:]); !errors.Is(readErr, io.EOF) {
		t.Fatalf("expected physical socket EOF on shutdown, got %v", readErr)
	}
	err = child.Wait()
	waited = true
	exit, isExit := errors.AsType[*exec.ExitError](err)
	hasSignal := strings.Contains(output.String(), "terminated")
	if !isExit || exit.ExitCode() != 1 || !hasSignal || strings.Contains(output.String(), successReport) {
		t.Fatalf("expected orderly exit 1 with signal cause and no success; got %v: %s", err, &output)
	}
}

func waitForTCPQuery(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var header [2]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(io.Discard, conn, int64(binary.BigEndian.Uint16(header[:]))); err != nil {
		t.Fatal(err)
	}
}
