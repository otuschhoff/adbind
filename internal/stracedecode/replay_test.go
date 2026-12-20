package stracedecode

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestReplayRejectsInvalidResponseLength(t *testing.T) {
	for _, length := range []uint32{0, 1, 2, 3, 4, 5, 6, 7, maxReplayResponse + 1, ^uint32(0)} {
		client, server := net.Pipe()
		replayDeadline(t, client)
		go func() {
			defer func() {
				if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
			}()
			header := make([]byte, 8)
			binary.LittleEndian.PutUint32(header, length)
			_, _ = server.Write(header)
		}()
		body, err := readWinbindResponse(client)
		if closeErr := client.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err == nil || body != nil {
			t.Fatalf("invalid declared length %d accepted: bytes=%d err=%v", length, len(body), err)
		}
	}
}

func replayFrame(size uint32) []byte {
	body := make([]byte, size)
	binary.LittleEndian.PutUint32(body, size)
	binary.LittleEndian.PutUint32(body[4:], 2)
	return body
}

func TestReplayResponseBoundsAndTruncation(t *testing.T) {
	for _, size := range []uint32{replayHeaderBytes, maxReplayResponse} {
		client, server := net.Pipe()
		replayDeadline(t, client)
		want := replayFrame(size)
		done := make(chan error, 1)
		go func() {
			defer func() {
				if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
			}()
			for _, fragment := range [][]byte{want[:3], want[3:8], want[8:]} {
				if len(fragment) == 0 {
					continue
				}
				if _, err := server.Write(fragment); err != nil {
					done <- err
					return
				}
			}
			done <- nil
		}()
		got, err := readWinbindResponse(client)
		if closeErr := client.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("size %d: bytes=%d err=%v", size, len(got), err)
		}
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	for _, size := range []int{0, 3, 7, 8, 15} {
		client, server := net.Pipe()
		replayDeadline(t, client)
		go func() {
			defer func() {
				if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
			}()
			_, _ = server.Write(replayFrame(16)[:size])
		}()
		got, err := readWinbindResponse(client)
		if closeErr := client.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
		if err == nil || got != nil {
			t.Fatalf("truncated at %d accepted: bytes=%d err=%v", size, len(got), err)
		}
	}
}

func TestReplayRejectsInvalidRequestsBeforeWriting(t *testing.T) {
	valid := makeRequestWithCmdAndUser(25, "synthetic")
	zeroLength := bytes.Clone(valid)
	clear(zeroLength[:4])
	shortLength := bytes.Clone(valid)
	binary.LittleEndian.PutUint32(shortLength, minReplayRequest-1)
	for _, raw := range [][]byte{nil, valid[:23], valid[:len(valid)-1], zeroLength, shortLength, make([]byte, protocol.WinbindMaxExtraData+1)} {
		conn := &shortReplayConn{limit: 7}
		if err := writeWinbindRequest(conn, raw); err == nil || conn.buffer.Len() != 0 {
			t.Fatalf("invalid request bytes=%d: err=%v sent=%d", len(raw), err, conn.buffer.Len())
		}
	}
}

func TestReplayCancellationAndStalls(t *testing.T) {
	for _, stage := range []string{"write", "read", "partial-header", "partial-body"} {
		for _, cancelEarly := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/cancel=%v", stage, cancelEarly), func(t *testing.T) {
				client, server := net.Pipe()
				t.Cleanup(func() {
					if err := client.Close(); err != nil {
						t.Error(err)
					}
					if err := server.Close(); err != nil {
						t.Error(err)
					}
				})
				raw := makeRequestWithCmdAndUser(25, "synthetic")
				started := make(chan struct{})
				finished := make(chan struct{})
				go func() {
					defer close(finished)
					if stage != "write" {
						_, _ = io.ReadFull(server, make([]byte, len(raw)))
					}
					close(started)
					switch stage {
					case "partial-header":
						_, _ = server.Write(replayFrame(16)[:3])
					case "partial-body":
						_, _ = server.Write(replayFrame(16)[:9])
					}
					_, _ = io.Copy(io.Discard, server)
				}()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				budget := 40 * time.Millisecond
				if cancelEarly {
					budget = time.Second
					go func() {
						<-started
						cancel()
					}()
				}
				start := time.Now()
				_, err := replayExchange(ctx, client, raw, budget)
				expected := context.DeadlineExceeded
				if cancelEarly {
					expected = context.Canceled
				}
				if !errors.Is(err, expected) || time.Since(start) > 2*time.Second {
					t.Fatalf("bounded %s: elapsed=%s err=%v", stage, time.Since(start), err)
				}
				if err := client.Close(); err != nil {
					t.Error(err)
				}
				if err := server.Close(); err != nil {
					t.Error(err)
				}
				<-finished
			})
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	conn := &shortReplayConn{limit: 7}
	if _, err := replayExchange(ctx, conn, nil, time.Second); !errors.Is(err, context.Canceled) || conn.buffer.Len() != 0 {
		t.Fatalf("already canceled exchange touched connection: %v", err)
	}
}

func captureReplayOutput(t *testing.T, action func() error) (string, error) {
	t.Helper()
	output, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := output.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	original := os.Stdout
	os.Stdout = output
	defer func() { os.Stdout = original }()
	actionErr := action()
	if _, seekErr := output.Seek(0, io.SeekStart); seekErr != nil {
		t.Fatal(seekErr)
	}
	body, err := io.ReadAll(output)
	if err != nil {
		t.Fatal(err)
	}
	return string(body), actionErr
}

func replayTrace(t *testing.T, command uint32, secret string, response []byte) (string, []byte) {
	t.Helper()
	request := replayRequest(command, secret)
	return writeReplayTrace(t, "--authenticate=alice%"+secret, request, response), request
}

func replayRequest(command uint32, secret string) []byte {
	request := makeRequestWithCmdAndUser(command, "pam_winbind")
	copy(request[824:], secret)
	return append(request, []byte(secret)...)
}

func writeReplayTrace(t *testing.T, argument string, request, response []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "synthetic.strace")
	trace := fmt.Sprintf("execve(\"/usr/bin/wbinfo\", [\"wbinfo\", \"%s\"], 0x0) = 0\nwrite(3, \"%s\", %d) = %d\nread(3, \"%s\", %d) = %d\n",
		argument, replayEscaped(request), len(request), len(request), replayEscaped(response), len(response), len(response))
	if err := os.WriteFile(path, []byte(trace), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func replayEscaped(body []byte) string {
	var text strings.Builder
	for _, b := range body {
		fmt.Fprintf(&text, "\\%03o", b)
	}
	return text.String()
}

func assertReplayPrivate(t *testing.T, output, secret string) {
	t.Helper()
	for _, forbidden := range []string{secret, hex.EncodeToString([]byte(secret)), hex.Dump([]byte(secret))} {
		if strings.Contains(output, forbidden) {
			t.Fatalf("credential leaked in diagnostic output: %q", output)
		}
	}
	for i := 0; i+8 <= len(secret); i++ {
		chunk := secret[i : i+8]
		if strings.Contains(output, chunk) || strings.Contains(output, fmt.Sprintf("% x", chunk)) {
			t.Fatalf("partial credential chunk %q leaked in diagnostic output: %q", chunk, output)
		}
	}
	if !strings.Contains(output, "redacted") {
		t.Fatalf("output did not acknowledge redaction: %q", output)
	}
}

func TestReplayPrivacyShowCompareAndLive(t *testing.T) {
	const secret = "Phase12SyntheticPassword"
	response := replayFrame(4008 + uint32(len(secret)))
	copy(response[8:], secret)
	copy(response[4008:], secret)
	path, raw := replayTrace(t, 13, secret, response)
	for _, action := range []func() error{
		func() error {
			return (&reportOutput{out: os.Stdout, dumpPacketHex: true}).run(t.Context(), path, nil, nil, true, true)
		},
		func() error {
			return (&reportOutput{out: os.Stdout, dumpPacketHex: true}).compareStrace(t.Context(), path, path, nil, nil, true, true)
		},
	} {
		output, err := captureReplayOutput(t, action)
		if err != nil {
			t.Fatal(err)
		}
		assertReplayPrivate(t, output, secret)
		if !strings.Contains(output, "packet 1:") {
			t.Fatalf("privacy control rendered no packets: %q", output)
		}
	}

	testReplayLivePrivacy(t, secret, response, path, raw)
}

func TestReplayPreflightAndDialCancellation(t *testing.T) {
	path, _ := replayTrace(t, 13, "SyntheticPreflight", replayFrame(4008))
	for _, spec := range []string{"", "1", "2", "99-2000000000"} {
		filter, err := parsePacketFilter(spec)
		if err != nil {
			t.Fatal(err)
		}
		calls := 0
		_, err = captureReplayOutput(t, func() error {
			return (&reportOutput{out: os.Stdout}).liveTestWithDial(context.Background(), replayOptions{socket: filepath.Join(t.TempDir(), "target"), timeout: time.Second}, path, filter, nil, true, true, nil,
				func(context.Context, string, string) (net.Conn, error) {
					calls++
					return nil, errors.New("must not dial")
				})
		})
		if err == nil || calls != 0 {
			t.Fatalf("unsafe or incomplete selection dialed: filter=%v calls=%d err=%v", filter, calls, err)
		}
	}
	for _, tc := range []struct {
		name         string
		cancelParent bool
		returnConn   bool
		want         error
	}{
		{name: "dial deadline", want: context.DeadlineExceeded},
		{name: "parent cancellation during dial", cancelParent: true, want: context.Canceled},
		{name: "parent cancellation at connection handoff", cancelParent: true, returnConn: true, want: context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			calls := 0
			done := make(chan struct{})
			var conn, peer net.Conn
			if tc.returnConn {
				conn, peer = net.Pipe()
				t.Cleanup(func() { _ = conn.Close(); _ = peer.Close() })
				if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			dial := func(dialCtx context.Context, _, _ string) (net.Conn, error) {
				defer close(done)
				calls++
				if _, ok := dialCtx.Deadline(); !ok {
					return nil, errors.New("missing owned dial deadline")
				}
				if tc.cancelParent {
					cancel()
				}
				if tc.returnConn {
					return conn, nil
				}
				<-dialCtx.Done()
				return nil, dialCtx.Err()
			}
			_, err := captureReplayOutput(t, func() error {
				options := replayOptions{
					socket: filepath.Join(t.TempDir(), "target"), timeout: 40 * time.Millisecond, allowSensitive: true,
				}
				return (&reportOutput{out: os.Stdout}).liveTestWithDial(
					ctx, options, path, nil, nil, true, true, nil, dial,
				)
			})
			if !errors.Is(err, tc.want) || calls != 1 {
				t.Fatalf("dial ownership lost: calls=%d err=%v", calls, err)
			}
			select {
			case <-done:
			default:
				t.Fatal("returned before dial completed")
			}
			if peer != nil {
				var buf [1]byte
				if n, err := peer.Read(buf[:]); n != 0 || !errors.Is(err, io.EOF) {
					t.Fatalf("canceled handoff must close without writing: n=%d err=%v", n, err)
				}
			}
		})
	}
}

func TestReplayCLIUsesOnlyExplicitPrivateSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix replay integration runs on Unix; Windows remains cross-build only")
	}
	const secret = "SyntheticCLIOnlySecret"
	response := replayFrame(4008)
	copy(response[8:], secret)
	path, request := replayTrace(t, 13, secret, response)
	socket := filepath.Join(t.TempDir(), "replay.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := listener.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	if deadlineErr := listener.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	done := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		defer func() {
			if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				t.Error(closeErr)
			}
		}()
		if deadlineErr := conn.SetDeadline(time.Now().Add(2 * time.Second)); deadlineErr != nil {
			done <- deadlineErr
			return
		}
		got := make([]byte, len(request))
		if _, readErr := io.ReadFull(conn, got); readErr != nil {
			done <- readErr
			return
		}
		if !bytes.Equal(got, remapRequestForLiveCompat(traceMetadata{}, request)) {
			done <- errors.New("CLI altered replay request")
			return
		}
		for _, fragment := range [][]byte{response[:3], response[3:8], response[8:]} {
			if _, writeErr := conn.Write(fragment); writeErr != nil {
				done <- writeErr
				return
			}
		}
		trailing, trailingErr := io.ReadAll(conn)
		if trailingErr == nil && len(trailing) != 0 {
			trailingErr = errors.New("unexpected duplicate request bytes")
		}
		done <- trailingErr
	}()
	output, err := captureReplayOutput(t, func() error {
		command := newCommand(nil)
		command.SetArgs([]string{"live-test", "--file", path, "--socket", socket, "--timeout", "1s", "--allow-sensitive-replay", "--dump-packet"})
		return command.ExecuteContext(context.Background())
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	assertReplayPrivate(t, output, secret)
	if !strings.Contains(output, "1 request/response pairs matched") {
		t.Fatalf("missing accurate success count: %q", output)
	}
}

func testReplayLivePrivacy(t *testing.T, secret string, response []byte, path string, raw []byte) {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "never-a-real-socket")
	filter, err := parsePacketFilter("1-2000000000")
	if err != nil {
		t.Fatal(err)
	}
	for _, mismatch := range []bool{false, true} {
		for _, ignored := range []bool{false, true} {
			received := make(chan []byte, 1)
			dialCalls := 0
			dial := func(_ context.Context, network, address string) (net.Conn, error) {
				dialCalls++
				if network != "unix" || address != socket {
					return nil, errors.New("unexpected target")
				}
				client, server := net.Pipe()
				go func() {
					defer func() {
						if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
							t.Error(err)
						}
					}()
					_ = server.SetDeadline(time.Now().Add(2 * time.Second))
					got := make([]byte, len(raw))
					_, err := io.ReadFull(server, got)
					if err != nil {
						received <- nil
						return
					}
					live := bytes.Clone(response)
					if mismatch {
						live[8] ^= 1
					}
					_, _ = server.Write(live)
					received <- got
				}()
				return client, nil
			}
			var ignore rangeFilter[uint32]
			if ignored {
				var err error
				ignore, err = parseIgnoreCmdMismatchFilter("12-4294967295")
				if err != nil {
					t.Fatal(err)
				}
			}
			output, err := captureReplayOutput(t, func() error {
				report := &reportOutput{out: os.Stdout, dumpPacketHex: true}
				return report.liveTestWithDial(
					context.Background(), replayOptions{socket: socket, timeout: time.Second, allowSensitive: true},
					path, filter, nil, true, true, ignore, dial,
				)
			})
			if (err != nil) != (mismatch && !ignored) {
				t.Fatalf("mismatch=%v ignored=%v: %v", mismatch, ignored, err)
			}
			assertReplayPrivate(t, output, secret)
			if dialCalls != 1 || !bytes.Equal(<-received, remapRequestForLiveCompat(traceMetadata{}, raw)) {
				t.Fatal("replay retried or changed private request bytes")
			}
			if mismatch && ignored && !strings.Contains(output, "0 request/response pairs matched") {
				t.Fatal("ignored mismatch counted as matched")
			}
		}
	}
}

func TestReplayTargetsAndPreflightNeverDialOnError(t *testing.T) {
	invalidConfig := filepath.Join(t.TempDir(), "invalid.yaml")
	if err := os.WriteFile(invalidConfig, []byte("socket_path: /synthetic/target\nunknown_field: credential\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, options := range []replayOptions{
		{timeout: time.Second},
		{socket: "/synthetic/target", config: invalidConfig, timeout: time.Second},
		{socket: "relative", timeout: time.Second},
		{socket: "/synthetic/../target", timeout: time.Second},
		{socket: "/synthetic/target\x00different", timeout: time.Second},
		{socket: "/synthetic/target", timeout: 0},
		{socket: "/synthetic/target", timeout: -1},
		{socket: "/synthetic/target", timeout: maxReplayTimeout + 1},
		{config: invalidConfig, timeout: time.Second},
		{config: invalidConfig + ".missing", timeout: time.Second},
	} {
		calls := 0
		err := (&reportOutput{out: os.Stdout}).liveTestWithDial(context.Background(), options, "missing.strace", nil, nil, true, true, nil,
			func(context.Context, string, string) (net.Conn, error) {
				calls++
				return nil, errors.New("must not dial")
			})
		if err == nil || calls != 0 {
			t.Fatalf("invalid options %#v dialed %d times: %v", options, calls, err)
		}
	}
	for _, contents := range []string{
		"domain:\n  dns_domain: example.invalid\n",
		"socket_path: /synthetic/target\ndomain:\n  dns_domain: example.invalid\n",
	} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		target, err := (replayOptions{config: path, timeout: maxReplayTimeout}).target()
		if strings.Contains(contents, "socket_path:") && runtime.GOOS != "windows" {
			if err != nil || target != "/synthetic/target" {
				t.Fatalf("explicit config: target=%q err=%v", target, err)
			}
		} else if err == nil {
			t.Fatal("defaulted or unsupported configuration was accepted as a replay target")
		}
	}
}

func TestReplayNativeCredentialCommandsAreRedacted(t *testing.T) {
	for _, version := range []int{31, 32, 33} {
		commands, err := protocol.NativeCommands(version)
		if err != nil {
			t.Fatal(err)
		}
		for _, command := range commands {
			if !sensitivePacket(command.Name) {
				continue
			}
			if !sensitiveCommand(traceMetadata{}, command.Wire, commandName(command.Wire)) {
				t.Fatalf("native%d %s misclassified as safe", version, command.Name)
			}
			for _, size := range []uint32{minReplayRequest, 2128, 2136} {
				const secret = "NativeSyntheticSecret"
				request := make([]byte, size)
				binary.LittleEndian.PutUint32(request, size)
				binary.LittleEndian.PutUint32(request[4:], command.Wire)
				copy(request[24:], secret)
				copy(request[824:], secret)
				response := replayFrame(4008)
				copy(response[8:], secret)
				output, err := captureReplayOutput(t, func() error {
					if err := (&reportOutput{out: os.Stdout}).decodeRequest(traceMetadata{}, request, nil); err != nil {
						return err
					}
					return (&reportOutput{out: os.Stdout}).decodeResponse(traceMetadata{}, response, command.Wire, commandName(command.Wire))
				})
				if err != nil {
					t.Fatal(err)
				}
				assertReplayPrivate(t, output, secret)
			}
		}
	}
}

type shortReplayConn struct {
	net.Conn
	buffer bytes.Buffer
	limit  int
}

func (c *shortReplayConn) Write(body []byte) (int, error) {
	if len(body) > c.limit {
		body = body[:c.limit]
	}
	return c.buffer.Write(body)
}

func TestReplayCompletesShortWrites(t *testing.T) {
	raw := makeRequestWithCmdAndUser(25, "synthetic")
	conn := &shortReplayConn{limit: 7}
	if err := writeWinbindRequest(conn, raw); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(conn.buffer.Bytes(), raw) {
		t.Fatalf("short write lost request bytes: got=%d want=%d", conn.buffer.Len(), len(raw))
	}
}

func TestReplayRejectsNoProgress(t *testing.T) {
	conn := &shortReplayConn{limit: 0}
	if err := writeWinbindRequest(conn, makeRequestWithCmdAndUser(25, "synthetic")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("no-progress write must fail explicitly, got %v", err)
	}
}

func replayDeadline(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
}

type replayFaultConn struct {
	net.Conn
	deadlineErr error
	write       func([]byte) (int, error)
}

func (c *replayFaultConn) SetDeadline(time.Time) error { return c.deadlineErr }
func (c *replayFaultConn) Write(body []byte) (int, error) {
	return c.write(body)
}

func TestReplayPreservesTransportErrors(t *testing.T) {
	sentinel := errors.New("synthetic transport failure")
	raw := makeRequestWithCmdAndUser(25, "synthetic")
	for _, written := range []int{0, 3} {
		conn := &replayFaultConn{write: func([]byte) (int, error) { return written, sentinel }}
		if err := writeWinbindRequest(conn, raw); !errors.Is(err, sentinel) {
			t.Fatalf("lost write failure after %d bytes: %v", written, err)
		}
	}
	conn := &replayFaultConn{deadlineErr: sentinel, write: func([]byte) (int, error) {
		t.Fatal("deadline failure must prevent I/O")
		return 0, nil
	}}
	if _, err := replayExchange(context.Background(), conn, raw, time.Second); !errors.Is(err, sentinel) {
		t.Fatalf("lost deadline setup failure: %v", err)
	}
}

func TestReplayOrdinaryDecodeStillShowsFields(t *testing.T) {
	raw := makeRequestWithCmdAndUser(protocol.WinbindCmdGetUserByName, "ordinary-query")
	output, err := captureReplayOutput(t, func() error {
		return (&reportOutput{out: os.Stdout, dumpPacketHex: true}).decodeRequest(traceMetadata{}, raw, nil)
	})
	if err != nil || !strings.Contains(output, "ordinary-query") || strings.Contains(output, "redacted") {
		t.Fatalf("noncredential rendering changed unexpectedly: err=%v output=%q", err, output)
	}
}

func TestReplayCLIPropagatesCanceledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	command := newCommand(nil)
	command.SetOut(io.Discard)
	command.SetErr(io.Discard)
	command.SetArgs([]string{"live-test", "--file", "must-not-be-read", "--socket", "/synthetic/must-not-be-contacted"})
	if err := command.ExecuteContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("CLI lost caller cancellation: %v", err)
	}
}

func TestReplayCompareRetainsEachInvocationPrivacy(t *testing.T) {
	const secret = "SyntheticComparisonSecret"
	response := replayFrame(4008)
	copy(response[8:], secret)
	reference, _ := replayTrace(t, 32, secret, response)
	target := writeReplayTrace(t, "--ping", replayRequest(32, "ordinary"), replayFrame(4008))
	for _, paths := range [][2]string{{reference, target}, {target, reference}} {
		output, err := captureReplayOutput(t, func() error {
			return (&reportOutput{out: os.Stdout}).compareStrace(t.Context(), paths[0], paths[1], nil, nil, true, true)
		})
		if err != nil {
			t.Fatal(err)
		}
		assertReplayPrivate(t, output, secret)
	}
}

func TestReplayMalformedReferenceResponsesNeverDial(t *testing.T) {
	for _, response := range [][]byte{replayFrame(8)[:7], make([]byte, 8), replayFrame(16)[:8], replayFrame(maxReplayResponse + 1)[:8]} {
		path, _ := replayTrace(t, 13, "SyntheticInvalidReference", response)
		calls := 0
		_, err := captureReplayOutput(t, func() error {
			return (&reportOutput{out: os.Stdout}).liveTestWithDial(context.Background(), replayOptions{socket: filepath.Join(t.TempDir(), "target"), timeout: time.Second, allowSensitive: true}, path, nil, nil, true, false, nil,
				func(context.Context, string, string) (net.Conn, error) {
					calls++
					return nil, errors.New("must not dial")
				})
		})
		if err == nil || calls != 0 {
			t.Fatalf("invalid reference response bytes=%d: calls=%d err=%v", len(response), calls, err)
		}
	}
}

func TestReplayRedactionPreservesAllowedVariations(t *testing.T) {
	const secret = "SyntheticRedactionSecret"
	for _, command := range []uint32{13, 43} {
		reference := replayFrame(4008)
		live := bytes.Clone(reference)
		if command == 13 {
			binary.LittleEndian.PutUint32(live[4:], 3)
		} else {
			copy(reference[8:], secret)
			copy(live[8:], "other-netbios-name")
		}
		raw := replayRequest(command, secret)
		argument := "--authenticate=alice%" + secret
		if command == 13 {
			clear(raw[24+protocol.WinbindFixedStringLen : 24+2*protocol.WinbindFixedStringLen])
			copy(raw[24+protocol.WinbindFixedStringLen:], "wbinfo")
			argument = "-n"
		}
		path := writeReplayTrace(t, argument, raw, reference)
		peerDone := make(chan error, 1)
		dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			client, server := net.Pipe()
			go func() {
				defer func() {
					if err := server.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Error(err)
					}
				}()
				if err := server.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
					peerDone <- err
					return
				}
				if _, err := io.ReadFull(server, make([]byte, len(raw))); err != nil {
					peerDone <- err
					return
				}
				_, err := server.Write(live)
				peerDone <- err
			}()
			return client, nil
		}
		output, err := captureReplayOutput(t, func() error {
			return (&reportOutput{out: os.Stdout}).liveTestWithDial(context.Background(), replayOptions{socket: filepath.Join(t.TempDir(), "target"), timeout: time.Second, allowSensitive: true}, path, nil, nil, true, true, nil, dial)
		})
		if err != nil {
			t.Fatalf("cmd%d lost allowed variation: %v", command, err)
		}
		if err := <-peerDone; err != nil {
			t.Fatal(err)
		}
		assertReplayPrivate(t, output, secret)
		if !strings.Contains(output, "1 request/response pairs matched") ||
			!strings.Contains(output, "allowed compatibility variation; details redacted") {
			t.Fatalf("cmd%d lost comparison parity or safe note: %q", command, output)
		}
	}
}
