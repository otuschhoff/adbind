//go:build !windows

package server

import (
	"bufio"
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// mockHandler is a test implementation of RequestHandler
type mockHandler struct {
	handleFunc func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

func closeSocketFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

func TestReadWinbindFrameOwnershipAndBounds(t *testing.T) {
	t.Parallel()

	const nativeSize = 2128
	const nextSize = 1824
	next := make([]byte, nextSize)
	binary.LittleEndian.PutUint32(next, nextSize)
	binary.LittleEndian.PutUint32(next[4:], protocol.WinbindCmdInterfaceVersion)
	for _, tt := range []struct {
		name      string
		buffer    int
		extra     uint32
		truncated bool
		oversized bool
	}{
		{name: "borrowed native fixed frame", buffer: 4096},
		{name: "native extra beyond reader", buffer: 4096, extra: 4097},
		{name: "native fixed frame beyond reader", buffer: 64, extra: 7},
		{name: "exact limit", buffer: 4096, extra: protocol.WinbindMaxExtraData - nativeSize},
		{name: "oversized native frame", buffer: 4096, oversized: true},
		{name: "truncated native extra", buffer: 4096, extra: 7, truncated: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			frame := make([]byte, nativeSize+tt.extra)
			binary.LittleEndian.PutUint32(frame, nativeSize)
			binary.LittleEndian.PutUint32(frame[4:], protocol.WinbindCmdInterfaceVersion)
			commandOffset, extraOffset, _ := protocol.NativeRequestLayout(nativeSize)
			frame[commandOffset] = 0x7f
			extraLen := tt.extra
			if tt.oversized {
				extraLen = protocol.WinbindMaxExtraData - nativeSize + 1
			}
			binary.LittleEndian.PutUint32(frame[extraOffset:], extraLen)
			copy(frame[nativeSize:], bytes.Repeat([]byte{0xfc}, len(frame)-nativeSize))
			stream := frame
			switch {
			case tt.truncated:
				stream = stream[:len(stream)-1]
			case !tt.oversized:
				stream = append(stream, next...)
			}
			reader := bufio.NewReaderSize(bytes.NewReader(stream), tt.buffer)
			got := readWinbindFrame(nil, reader)
			if tt.truncated || tt.oversized {
				if got != nil {
					t.Fatal("invalid request frame accepted")
				}
				return
			}
			req, err := protocol.ParseRequest(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(readWinbindFrame(nil, reader), next) {
				t.Fatal("native frame consumed bytes from the next request")
			}
			reader.Reset(bytes.NewReader(make([]byte, tt.buffer)))
			if _, err := reader.Peek(tt.buffer); err != nil {
				t.Fatal(err)
			}
			if req.CommandData[0] != 0x7f || !bytes.Equal(req.ExtraData, frame[nativeSize:]) {
				t.Fatal("decoded request aliased the frame reader")
			}
		})
	}
}

func TestLegacySocketFrameIOBoundaries(t *testing.T) {
	t.Parallel()

	const frameSize = 1824
	frame := make([]byte, frameSize)
	binary.LittleEndian.PutUint32(frame, frameSize)
	binary.LittleEndian.PutUint32(frame[4:], protocol.WinbindCmdInterfaceVersion)
	first := protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: 2}
	second := protocol.WinbinddResponse{Result: protocol.WinbindResultError, StructVersion: 2}
	firstBytes, err := first.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	secondBytes, err := second.Serialize()
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name        string
		failReadAt  int
		failWriteAt int
		writeMode   string
		wantCalls   int
		wantTrace   string
		wantOutput  string
	}{
		{name: "initial read deadline", failReadAt: 1, wantTrace: "rC"},
		{name: "renewal with buffered frame", failReadAt: 2, wantCalls: 1, wantTrace: "rRWwrC", wantOutput: string(firstBytes)},
		{name: "write deadline", failWriteAt: 1, wantCalls: 1, wantTrace: "rRWC"},
		{
			name: "write deadline renewal", failWriteAt: 2, wantCalls: 2,
			wantTrace: "rRWwrWC", wantOutput: string(firstBytes),
		},
		{name: "zero write progress", writeMode: "zero", wantCalls: 1, wantTrace: "rRWwC"},
		{name: "partial write with error", writeMode: "error", wantCalls: 1, wantTrace: "rRWwC", wantOutput: string(firstBytes[:1])},
		{
			name: "ordered replies with partial progress", writeMode: "partial", wantCalls: 2,
			wantTrace: "rRWwwrWwrRC", wantOutput: string(firstBytes) + string(secondBytes),
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			conn := &legacyFrameConn{
				input: bytes.NewReader(bytes.Repeat(frame, 2)), failReadAt: tt.failReadAt,
				failWriteAt: tt.failWriteAt, writeMode: tt.writeMode, trace: make([]byte, 0, len(tt.wantTrace)),
			}
			calls := 0
			handler := &mockHandler{handleFunc: func(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
				calls++
				if req.Cmd != protocol.WinbindCmdInterfaceVersion {
					t.Errorf("unexpected command: %d", req.Cmd)
				}
				if calls == 1 {
					resp := first
					return &resp, nil
				}
				resp := second
				return &resp, nil
			}}
			svc, err := NewServer(nil, "", handler)
			if err != nil {
				t.Fatal(err)
			}
			svc.handleConnection(conn)
			if got := string(conn.trace); got != tt.wantTrace || calls != tt.wantCalls {
				t.Errorf("trace %q and %d dispatches, want %q and %d", got, calls, tt.wantTrace, tt.wantCalls)
			}
			if got := conn.output.String(); got != tt.wantOutput {
				t.Errorf("response bytes differ (got %d, want %d)", len(got), len(tt.wantOutput))
			}
			snapshot := svc.Admission()
			if snapshot.Workers != 0 || snapshot.ReservedBytes != 0 {
				t.Fatalf("frame I/O exit leaked admission: %+v", snapshot)
			}
		})
	}
}

type legacyFrameConn struct {
	net.Conn
	input          *bytes.Reader
	output         bytes.Buffer
	trace          []byte
	failReadAt     int
	failWriteAt    int
	writeMode      string
	writeModeAt    int
	readDeadlines  int
	writeDeadlines int
	writes         int
}

func (c *legacyFrameConn) SetReadDeadline(time.Time) error {
	c.trace = append(c.trace, 'r')
	c.readDeadlines++
	if c.readDeadlines == c.failReadAt {
		return errors.New("fixture read deadline failure")
	}
	return nil
}

func (c *legacyFrameConn) SetWriteDeadline(time.Time) error {
	c.trace = append(c.trace, 'W')
	c.writeDeadlines++
	if c.writeDeadlines == c.failWriteAt {
		return errors.New("fixture write deadline failure")
	}
	return nil
}

func (c *legacyFrameConn) Read(p []byte) (int, error) {
	c.trace = append(c.trace, 'R')
	return c.input.Read(p)
}

func (c *legacyFrameConn) Write(p []byte) (int, error) {
	c.trace = append(c.trace, 'w')
	c.writes++
	if c.writes == max(1, c.writeModeAt) {
		switch c.writeMode {
		case "zero":
			return 0, nil
		case "error":
			n, err := c.output.Write(p[:1])
			return n, errors.Join(err, io.ErrClosedPipe)
		case "partial":
			return c.output.Write(p[:1])
		}
	}
	return c.output.Write(p)
}

func TestSmallUnixWinbindRepliesMatchSerialization(t *testing.T) {
	t.Parallel()

	const frameSize = 1824
	request := make([]byte, frameSize)
	binary.LittleEndian.PutUint32(request, frameSize)
	binary.LittleEndian.PutUint32(request[4:], protocol.WinbindCmdInterfaceVersion)
	replies := []protocol.WinbinddResponse{
		{Result: protocol.WinbindResultOK, ExtraData: []byte{0, 0xff, 0x7f}},
		{Result: protocol.WinbindResultError, WireLengthOverride: 4000},
		{Result: protocol.WinbindResultOK, ExtraData: []byte("later reply")},
	}
	calls := 0
	svc, err := NewServer(nil, "", &mockHandler{handleFunc: func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
		reply := replies[calls]
		calls++
		return &reply, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	client := startWinbindFixtureSocket(t, svc)
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for i, response := range replies {
		want, err := response.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		if n, err := client.Write(request); err != nil || n != len(request) {
			t.Fatalf("request %d: wrote %d bytes: %v", i, n, err)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(client, got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("reply %d differs from serialization", i)
		}
	}
}

func TestLargeWinbindSocketReplyBoundaries(t *testing.T) {
	const requestSize = 1824
	request := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(request, requestSize)
	binary.LittleEndian.PutUint32(request[4:], protocol.WinbindCmdInterfaceVersion)
	const fixedSize = 4008

	for _, tt := range []struct {
		name        string
		size        int
		writeMode   string
		writeModeAt int
		deadlineErr bool
		debug       bool
		record      bool
		trace       string
		wantCalls   int
		prefix      int // Negative means two complete replies.
	}{
		{name: "below threshold", size: winbindSegmentedExtraThreshold - 1, trace: "rRWwrWwrRC", wantCalls: 2, prefix: -1},
		{name: "exact threshold", size: winbindSegmentedExtraThreshold, trace: "rRWwwwrWwwwrRC", wantCalls: 2, prefix: -1},
		{name: "exact limit", size: protocol.WinbindMaxExtraData, trace: "rRWwwwrWwwwrRC", wantCalls: 2, prefix: -1},
		{name: "over limit", size: protocol.WinbindMaxExtraData + 1, trace: "rRC", wantCalls: 1},
		{name: "debug", size: winbindSegmentedExtraThreshold, debug: true, trace: "rRWwrWwrRC", wantCalls: 2, prefix: -1},
		{name: "recording", size: winbindSegmentedExtraThreshold, record: true, trace: "rRWwrWwrRC", wantCalls: 2, prefix: -1},
		{name: "deadline failure", size: winbindSegmentedExtraThreshold, deadlineErr: true, trace: "rRWC", wantCalls: 1},
		{name: "zero fixed progress", size: winbindSegmentedExtraThreshold, writeMode: "zero", writeModeAt: 2, trace: "rRWwwC", wantCalls: 1, prefix: 8},
		{name: "partial fixed with error", size: winbindSegmentedExtraThreshold, writeMode: "error", writeModeAt: 2, trace: "rRWwwC", wantCalls: 1, prefix: 9},
		{name: "partial extra with error", size: winbindSegmentedExtraThreshold, writeMode: "error", writeModeAt: 3, trace: "rRWwwwC", wantCalls: 1, prefix: fixedSize + 1},
		{name: "partial fixed progress", size: winbindSegmentedExtraThreshold, writeMode: "partial", writeModeAt: 2, trace: "rRWwwwwrWwwwrRC", wantCalls: 2, prefix: -1},
		{name: "partial extra progress", size: winbindSegmentedExtraThreshold, writeMode: "partial", writeModeAt: 3, trace: "rRWwwwwrWwwwrRC", wantCalls: 2, prefix: -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first := protocol.WinbinddResponse{
				Result: protocol.WinbindResultPending, StructVersion: 33, Length: 1,
				WireLengthOverride: 17, ExtraLen: 99,
				ExtraData: bytes.Repeat([]byte{0, 0xff, 0x80, 'x'}, (tt.size+3)/4)[:tt.size],
			}
			first.Data[0], first.Data[len(first.Data)-1] = 0xfe, 0x88
			second := first
			second.WireLengthOverride, second.Result, second.Data[0] = 0, protocol.WinbindResultOK, 0x21
			replies := []*protocol.WinbinddResponse{&first, &second}
			calls := 0
			svc, err := NewServer(nil, "", &mockHandler{handleFunc: func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
				calls++
				return replies[calls-1], nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			svc.SetDebugSocketRequests(tt.debug)
			var dir string
			if tt.record {
				dir = filepath.Join(t.TempDir(), "private")
				if recordErr := svc.SetRecordSocketDir(dir, new(logging.RecordRegistry)); recordErr != nil {
					t.Fatal(recordErr)
				}
			}
			conn := &legacyFrameConn{
				input: bytes.NewReader(bytes.Repeat(request, 2)), writeMode: tt.writeMode, writeModeAt: tt.writeModeAt,
			}
			if tt.deadlineErr {
				conn.failWriteAt = 1
			}
			svc.handleConnection(conn)
			if got := string(conn.trace); got != tt.trace || calls != tt.wantCalls {
				t.Fatalf("trace %q and %d dispatches, want %q and %d", got, calls, tt.trace, tt.wantCalls)
			}
			if snapshot := svc.Admission(); snapshot.Workers != 0 || snapshot.ReservedBytes != 0 {
				t.Fatalf("reply exit leaked admission: %+v", snapshot)
			}
			if tt.size > protocol.WinbindMaxExtraData {
				if first.Length != 1 || conn.output.Len() != 0 {
					t.Fatal("oversized reply was encoded or written")
				}
				return
			}
			for _, resp := range replies[:calls] {
				if int64(resp.Length) != int64(fixedSize+tt.size) {
					t.Errorf("actual response length = %d, want %d", resp.Length, fixedSize+tt.size)
				}
			}
			want, err := first.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if tt.prefix < 0 {
				next, err := second.Serialize()
				if err != nil {
					t.Fatal(err)
				}
				want = append(want, next...)
			} else {
				want = want[:tt.prefix]
			}
			if !bytes.Equal(conn.output.Bytes(), want) {
				t.Fatalf("unexpected wire bytes (got %d, want %d)", conn.output.Len(), len(want))
			}
			if tt.record {
				files, err := filepath.Glob(filepath.Join(dir, "*.log"))
				if err != nil || len(files) != 1 {
					t.Fatalf("record files: %v, %v", files, err)
				}
				data, err := os.ReadFile(files[0])
				if err != nil {
					t.Fatal(err)
				}
				rawLen := fmt.Sprintf("raw_len=%d\npayload=omitted", fixedSize+tt.size)
				if bytes.Count(data, []byte(rawLen)) != 2 || bytes.Contains(data, first.ExtraData[:12]) {
					t.Fatal("recording did not preserve response length and redaction")
				}
			}
		})
	}
}

func (c *legacyFrameConn) Close() error {
	c.trace = append(c.trace, 'C')
	return nil
}

func (c *legacyFrameConn) LocalAddr() net.Addr { return &net.UnixAddr{Name: "server", Net: "unix"} }

func (c *legacyFrameConn) RemoteAddr() net.Addr { return &net.UnixAddr{Name: "client", Net: "unix"} }

func FuzzSocketSidebands(f *testing.F) {
	f.Add([]byte("S-1-5-21-5-7-6-500\x00"))
	f.Add([]byte("U1000\nG1000\n"))
	f.Add([]byte("500,501\x00"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > protocol.WinbindMaxExtraData {
			return
		}
		before := append([]byte(nil), raw...)
		isValidSIDToUIDSideband(raw)
		isValidXIDsToSIDsSideband(raw)
		isValidLookupRIDSSideband(raw)
		sidToUIDSideband(raw)
		if !bytes.Equal(raw, before) {
			t.Fatal("sideband parser mutated input")
		}
	})
}

func TestNativeDeclaredExtraDataAtSocket(t *testing.T) {
	for _, size := range []uint32{2128, 2136} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "socket"))
			if err != nil {
				t.Fatal(err)
			}
			received := make(chan *protocol.WinbinddRequest, 1)
			handler := &mockHandler{handleFunc: func(request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
				received <- request
				return &protocol.WinbinddResponse{Result: protocol.WinbindResultOK}, nil
			}}
			service, err := NewServerWithListenerAndLimits(nil, "", handler, listener, netutil.Limits{}, nil)
			if err != nil {
				t.Fatal(err)
			}
			stopped := make(chan error, 1)
			go func() { stopped <- service.Start() }()
			t.Cleanup(func() {
				if stopErr := service.Stop(); stopErr != nil {
					t.Error(stopErr)
				}
				if startErr := <-stopped; startErr != nil {
					t.Error(startErr)
				}
			})
			client, err := net.Dial("unix", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer closeSocketFixture(t, client)
			if deadlineErr := client.SetDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
				t.Fatal(deadlineErr)
			}
			packet := make([]byte, size+3)
			binary.LittleEndian.PutUint32(packet, size)
			_, offset, ok := protocol.NativeRequestLayout(size)
			if !ok {
				t.Fatalf("unsupported fixture request size: %d", size)
			}
			binary.LittleEndian.PutUint32(packet[offset:], 3)
			copy(packet[size:], "ok\x00")
			if _, err := client.Write(packet); err != nil {
				t.Fatal(err)
			}
			select {
			case request := <-received:
				if string(request.ExtraData) != "ok\x00" {
					t.Fatalf("extra data %q", request.ExtraData)
				}
			case <-time.After(time.Second):
				t.Fatal("native extra data did not reach handler")
			}
		})
	}
}

type blockingContextHandler struct {
	mockHandler
	entered  chan struct{}
	finished chan struct{}
}

func (handler *blockingContextHandler) HandleRequestContext(ctx context.Context, _ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	close(handler.entered)
	defer close(handler.finished)
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestServerStopDrainsContextHandler(t *testing.T) {
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "socket"))
	if err != nil {
		t.Fatal(err)
	}
	handler := &blockingContextHandler{entered: make(chan struct{}), finished: make(chan struct{})}
	service, err := NewServerWithListenerAndLimits(nil, "", handler, listener, netutil.Limits{ShutdownTimeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if stopErr := service.Stop(); stopErr != nil {
			t.Error(stopErr)
		}
	})
	stopped := make(chan error, 1)
	go func() { stopped <- service.Start() }()
	client, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSocketFixture(t, client)
	const frameSize = 2128
	data := make([]byte, frameSize)
	binary.LittleEndian.PutUint32(data[:4], frameSize)
	binary.LittleEndian.PutUint32(data[4:8], protocol.WinbindCmdPing)
	if _, writeErr := client.Write(data); writeErr != nil {
		t.Fatal(writeErr)
	}
	select {
	case <-handler.entered:
	case <-time.After(time.Second):
		t.Fatal("handler not started")
	}
	if err := service.Stop(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-handler.finished:
	default:
		t.Fatal("handler leaked")
	}
	select {
	case err := <-stopped:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("accept loop leaked")
	}
	if err := service.Stop(); err != nil {
		t.Fatal(err)
	}
	connections, workers, size := service.work.Snapshot()
	if connections != 0 || workers != 0 || size != 0 {
		t.Fatal("server resources not drained")
	}
}

func TestServerExpiresPartialClient(t *testing.T) {
	service, err := NewServerWithLimits(nil, "", &mockHandler{}, netutil.Limits{IOTimeout: 20 * time.Millisecond}, nil)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer closeSocketFixture(t, right)
	done := make(chan struct{})
	go func() { defer close(done); service.handleConnection(left) }()
	if err := right.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("partial frame stuck")
	}
}

func TestServerUnreadResponseExpires(t *testing.T) {
	service, err := NewServerWithLimits(nil, "", &mockHandler{}, netutil.Limits{IOTimeout: 20 * time.Millisecond}, nil)
	if err != nil {
		t.Fatal(err)
	}
	left, right := net.Pipe()
	defer closeSocketFixture(t, right)
	done := make(chan struct{})
	go func() { defer close(done); service.handleConnection(left) }()
	const frameSize = 2128
	request := make([]byte, frameSize)
	binary.LittleEndian.PutUint32(request[:4], frameSize)
	binary.LittleEndian.PutUint32(request[4:8], protocol.WinbindCmdPing)
	if err := right.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := right.Write(request); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("unread response hung")
	}
	_, workers, size := service.work.Snapshot()
	if workers != 0 || size != 0 {
		t.Fatal("response credit leaked")
	}
}

func TestServerConcurrentStopAndRejectedAdmission(t *testing.T) {
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "socket"))
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewServerWithListenerAndLimits(nil, "", &mockHandler{}, listener, netutil.Limits{MaxBytes: 1, ShutdownTimeout: time.Second}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if stopErr := service.Stop(); stopErr != nil {
			t.Error(stopErr)
		}
	})
	started := make(chan error, 1)
	go func() { started <- service.Start() }()
	client, err := net.Dial("unix", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSocketFixture(t, client)
	if deadlineErr := client.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("byte overload admitted")
	}
	var callers sync.WaitGroup
	for count := 0; count < 8; count++ {
		callers.Add(1)
		go func() {
			defer callers.Done()
			if err := service.Stop(); err != nil {
				t.Error(err)
			}
		}()
	}
	callers.Wait()
	select {
	case err := <-started:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("listener did not drain")
	}
}

func (m *mockHandler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if m.handleFunc != nil {
		return m.handleFunc(req)
	}
	return &protocol.WinbinddResponse{
		Result: protocol.WinbindResultOK,
	}, nil
}

func TestNewServer(t *testing.T) {
	handler := &mockHandler{}
	socketPath := "/tmp/test.sock"

	server, err := NewServer(nil, socketPath, handler)
	if err != nil {
		t.Fatalf("NewServer() unexpected error: %v", err)
	}

	if server == nil {
		t.Fatal("NewServer() returned nil server")
	}

	if server.socketPath != socketPath {
		t.Errorf("NewServer() socketPath = %q, want %q", server.socketPath, socketPath)
	}

	if server.handler == nil {
		t.Error("NewServer() handler is nil")
	}
}

func TestServer_Stop_NoListener(t *testing.T) {
	handler := &mockHandler{}
	server, err := NewServer(nil, "", handler)
	if err != nil {
		t.Fatal("construct server fixture:", err)
	}
	if err := server.Stop(); err != nil {
		t.Errorf("Stop() with no listener unexpected error: %v", err)
	}
}

func TestRequestHandler_Interface(_ *testing.T) {
	// Verify mockHandler implements RequestHandler interface
	var _ RequestHandler = (*mockHandler)(nil)
}

func TestMockHandler_ReturnsOK(t *testing.T) {
	handler := &mockHandler{}

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdPing,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest() unexpected error: %v", err)
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("HandleRequest() Result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
}

func TestMockHandler_CustomFunction(t *testing.T) {
	called := false
	handler := &mockHandler{
		handleFunc: func(_ *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
			called = true
			return &protocol.WinbinddResponse{
				Result: protocol.WinbindResultError,
			}, nil
		},
	}

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdPing,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest() unexpected error: %v", err)
	}

	if !called {
		t.Error("HandleRequest() custom function was not called")
	}

	if resp.Result != protocol.WinbindResultError {
		t.Errorf("HandleRequest() Result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

func TestCmdName_KnownCommands(t *testing.T) {
	tests := []struct {
		cmd  uint32
		want string
	}{
		{cmd: protocol.WinbindCmdDomainInfo, want: "WINBINDD_DOMAIN_INFO"},
		{cmd: protocol.WinbindCmdDSGetDCName, want: "WINBINDD_DSGETDCNAME"},
		{cmd: protocol.WinbindCmdGetDCName, want: "WINBINDD_GETDCNAME"},
		{cmd: protocol.WinbindCmdUnixIDsToSIDs, want: "WINBINDD_XIDS_TO_SIDS"},
		{cmd: protocol.WinbindCmdCheckMachineAccount, want: "WINBINDD_LOOKUPRIDS"},
		{cmd: 21, want: "WINBINDD_LOOKUPSID"},
		{cmd: 22, want: "WINBINDD_LOOKUPNAME"},
	}

	for _, tt := range tests {
		if got := cmdName(tt.cmd); got != tt.want {
			t.Fatalf("cmdName(%d) = %q, want %q", tt.cmd, got, tt.want)
		}
	}
}

func TestCmdNameForRequest_Cmd43CompatUsesNetbiosName(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdAllocateUID}
	copy(req.Agent[:], []byte("wbinfo\x00"))

	if got := cmdNameForRequest(req); got != "WINBINDD_NETBIOS_NAME" {
		t.Fatalf("cmdNameForRequest(cmd43 compat) = %q, want %q", got, "WINBINDD_NETBIOS_NAME")
	}
}

func TestCmdNameForRequest_Cmd43NonCompatKeepsAllocateUID(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdAllocateUID}
	copy(req.Agent[:], []byte("service-account\x00"))

	if got := cmdNameForRequest(req); got != "WINBINDD_ALLOCATE_UID" {
		t.Fatalf("cmdNameForRequest(cmd43 non-compat) = %q, want %q", got, "WINBINDD_ALLOCATE_UID")
	}
}

func TestCmdNameForRequestWithProtocol_Cmd13Proto31UsesPamAuth(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdLookupName}

	if got := cmdNameForRequestWithProtocol(req, 31); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("cmdNameForRequestWithProtocol(cmd13, proto31) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
}

func TestRequestSummaryWithProtocol_Cmd13Proto31UsesPamAuth(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdLookupName}

	summary := requestSummaryWithProtocol(req, 31)
	if !strings.Contains(summary, "Cmd:        13 (WINBINDD_PAM_AUTH)") {
		t.Fatalf("requestSummaryWithProtocol missing proto31 cmd13 PAM_AUTH name:\n%s", summary)
	}
}

func TestRequestSummaryWithProtocol_Cmd9Proto31UsesGetPwEnt(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: 9}

	summary := requestSummaryWithProtocol(req, 31)
	if !strings.Contains(summary, "Cmd:        9 (WINBINDD_GETPWENT)") {
		t.Fatalf("requestSummaryWithProtocol missing proto31 cmd9 GETPWENT name:\n%s", summary)
	}
}

func TestParseSocketRequestWireLength(t *testing.T) {
	t.Parallel()

	const frameSize = 1824
	const payloadText = "G7001\n\x00"
	payload := []byte(payloadText)
	for _, mode := range []string{"fixed", "inline", "sideband"} {
		t.Run(mode, func(t *testing.T) {
			frame := make([]byte, frameSize)
			binary.LittleEndian.PutUint32(frame[:4], frameSize)
			binary.LittleEndian.PutUint32(frame[4:8], protocol.WinbindCmdUnixIDsToSIDs)
			var conn net.Conn
			var reader *bufio.Reader
			want := []byte(nil)
			switch mode {
			case "inline":
				want = payload
				binary.LittleEndian.PutUint32(frame[20:24], uint32(len(payloadText)))
				frame = append(frame, payload...)
			case "sideband":
				want = payload
				serverConn, clientConn := net.Pipe()
				defer closeSocketFixture(t, serverConn)
				defer closeSocketFixture(t, clientConn)
				conn = serverConn
				reader = preloadSideband(t, serverConn, clientConn, payload)
			}

			req, wireLen := parseSocketRequest(nil, conn, reader, frame)
			if wireLen != frameSize+len(want) {
				t.Fatalf("wire length = %d, want %d", wireLen, frameSize+len(want))
			}
			if req == nil || !bytes.Equal(req.ExtraData, want) || int(req.ExtraLen) != len(want) {
				t.Fatalf("decoded request did not preserve %s payload", mode)
			}
		})
	}
}

func TestReadXIDsToSIDsSideband_Valid(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)

	want := []byte("G7001\n\x00")
	reader := preloadSideband(t, serverConn, clientConn, want)
	got := readXIDsToSIDsSideband(nil, serverConn, reader)
	if !bytes.Equal(got, want) {
		t.Fatalf("readXIDsToSIDsSideband() = %q, want %q", got, want)
	}
}

func TestReadXIDsToSIDsSideband_InvalidPrefix(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)

	reader := preloadSideband(t, serverConn, clientConn, []byte("X7001\n\x00"))
	got := readXIDsToSIDsSideband(nil, serverConn, reader)
	if len(got) != 0 {
		t.Fatalf("readXIDsToSIDsSideband() = %q, want nil", got)
	}
}

func TestReadLookupRIDSSideband_Valid(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)

	want := []byte("7507\n\x00")
	reader := preloadSideband(t, serverConn, clientConn, want)
	got := readLookupRIDSSideband(nil, serverConn, reader)
	if !bytes.Equal(got, want) {
		t.Fatalf("readLookupRIDSSideband() = %q, want %q", got, want)
	}
}

func TestReadLookupRIDSSideband_InvalidToken(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)

	reader := preloadSideband(t, serverConn, clientConn, []byte("75x7\n\x00"))
	got := readLookupRIDSSideband(nil, serverConn, reader)
	if len(got) != 0 {
		t.Fatalf("readLookupRIDSSideband() = %q, want nil", got)
	}
}

func TestReadRequestSidebandSIDToUID_Valid(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)

	want := []byte("S-1-5-21-5-7-6-7507\n\x00")
	reader := preloadSideband(t, serverConn, clientConn, want)
	got := readRequestSideband(nil, serverConn, reader, protocol.WinbindCmdPing)
	if !bytes.Equal(got, want) {
		t.Fatalf("readRequestSideband(cmd25) = %q, want %q", got, want)
	}
}

func TestReadRequestSidebandSIDToUID_InvalidPrefix(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)

	reader := preloadSideband(t, serverConn, clientConn, []byte("U10001\n\x00"))
	got := readRequestSideband(nil, serverConn, reader, protocol.WinbindCmdPing)
	if len(got) != 0 {
		t.Fatalf("readRequestSideband(cmd25 invalid) = %q, want nil", got)
	}
}

func TestReadRequestSidebandCmd46SidAliases_Valid(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)

	want := []byte("S-1-5-21-5-7-6-7507\n\x00")
	reader := preloadSideband(t, serverConn, clientConn, want)
	got := readRequestSideband(nil, serverConn, reader, 46)
	if !bytes.Equal(got, want) {
		t.Fatalf("readRequestSideband(cmd46) = %q, want %q", got, want)
	}
}

func TestReadRequestSidebandCmd46SidAliases_InvalidPrefix(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)

	reader := preloadSideband(t, serverConn, clientConn, []byte("U10001\n\x00"))
	got := readRequestSideband(nil, serverConn, reader, 46)
	if len(got) != 0 {
		t.Fatalf("readRequestSideband(cmd46 invalid) = %q, want nil", got)
	}
}

func TestRequestSummaryCmd25SIDToUIDName(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdPing}
	req.ExtraData = []byte("S-1-5-21-5-7-6-7507\n\x00")

	summary := requestSummary(req)
	if !strings.Contains(summary, "Cmd:        25 (WINBINDD_SID_TO_UID)") {
		t.Fatalf("requestSummary missing SID_TO_UID cmd name:\n%s", summary)
	}
}

func preloadSideband(t *testing.T, serverConn, clientConn net.Conn, data []byte) *bufio.Reader {
	t.Helper()
	if err := serverConn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	written := make(chan error, 1)
	go func() { _, err := clientConn.Write(data); written <- err }()
	reader := bufio.NewReader(serverConn)
	if _, err := reader.Peek(len(data)); err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	if err := serverConn.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	return reader
}

func TestReadSidebandUnavailable(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer closeSocketFixture(t, serverConn)
	defer closeSocketFixture(t, clientConn)
	if got := readXIDsToSIDsSideband(nil, serverConn, bufio.NewReader(serverConn)); len(got) != 0 {
		t.Fatalf("unavailable sideband = %q, want nil", got)
	}
}

func TestSetRecordSocketDirCreatesDirectory(t *testing.T) {
	tmp := t.TempDir()
	server, err := NewServer(nil, "/tmp/test.sock", &mockHandler{})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}

	recordDir := filepath.Join(tmp, "sock-records", "nested")
	if err := server.SetRecordSocketDir(recordDir, nil); err == nil {
		t.Fatal("SetRecordSocketDir accepted a directory without a registry")
	}
	if err := server.SetRecordSocketDir(recordDir, new(logging.RecordRegistry)); err != nil {
		t.Fatalf("SetRecordSocketDir() error: %v", err)
	}
	if server.recordDir == "" {
		t.Fatal("SetRecordSocketDir() did not set server.recordDir")
	}
	if _, err := os.Stat(server.recordDir); err != nil {
		t.Fatalf("record directory not created: %v", err)
	}
}

func TestSocketRecordingSharesRetentionAcrossServers(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	var registry logging.RecordRegistry
	listener := &Server{}
	replacement := &Server{}
	for _, srv := range []*Server{listener, replacement} {
		if err := srv.SetRecordSocketDir(dir, &registry); err != nil {
			t.Fatal(err)
		}
	}

	var first *socketConversationRecorder
	for range logging.RecordMaxFiles {
		record := listener.startSocketRecording(nil)
		if record == nil {
			t.Fatal("recording stopped before the cap was reached")
		}
		t.Cleanup(func() { closeSocketRecorder(nil, record) })
		if first == nil {
			first = record
		}
	}
	if record := replacement.startSocketRecording(nil); record != nil {
		closeSocketRecorder(nil, record)
		t.Fatal("second server bypassed the shared active cap")
	}
	closeSocketRecorder(nil, first)
	record := replacement.startSocketRecording(nil)
	if record == nil {
		t.Fatal("closing a recording did not free a shared slot")
	}
	closeSocketRecorder(nil, record)
}

func TestSocketConversationRecorderWritesConversationFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private")
	recorder, _, err := newSocketConversationRecorder(dir, nil, new(logging.RecordRegistry))
	if err != nil {
		t.Fatalf("newSocketConversationRecorder() error: %v", err)
	}
	if recorder == nil {
		t.Fatal("newSocketConversationRecorder() returned nil recorder")
	}

	req := &protocol.WinbinddRequest{Length: 2128, Cmd: protocol.WinbindCmdPing}
	resp := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: 2}
	respRaw, err := resp.Serialize()
	if err != nil {
		t.Fatalf("Serialize() error: %v", err)
	}

	if recordRequestErr := recorder.RecordRequest(1, req, 3); recordRequestErr != nil {
		t.Fatalf("RecordRequest() error: %v", recordRequestErr)
	}
	if recordResponseErr := recorder.RecordResponse(1, resp, respRaw); recordResponseErr != nil {
		t.Fatalf("RecordResponse() error: %v", recordResponseErr)
	}
	if closeErr := recorder.Close(); closeErr != nil {
		t.Fatalf("Close() error: %v", closeErr)
	}

	matches, err := filepath.Glob(filepath.Join(dir, "conversation-*.log"))
	if err != nil {
		t.Fatalf("Glob() error: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("conversation files = %d, want 1", len(matches))
	}

	content, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("ReadFile() error: %v", err)
	}
	text := string(content)
	if !strings.Contains(text, "=== request #1") {
		t.Fatalf("record file missing request marker:\n%s", text)
	}
	if !strings.Contains(text, "=== response #1") {
		t.Fatalf("record file missing response marker:\n%s", text)
	}
	if !strings.Contains(text, "WINBINDD_PING") {
		t.Fatalf("record file missing command summary:\n%s", text)
	}
}

func TestSocketDiagnosticsNeverRecordPayloads(t *testing.T) {
	secret := []byte("synthetic-password-ticket-and-session-key")
	dir := filepath.Join(t.TempDir(), "private")
	recorder, _, err := newSocketConversationRecorder(dir, nil, new(logging.RecordRegistry))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := recorder.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	for command := uint32(0); command <= 100; command++ {
		req := &protocol.WinbinddRequest{Cmd: command, OrigCmd: command, ExtraData: secret}
		copy(req.Domain[:], secret)
		copy(req.Agent[:], secret)
		copy(req.AgentExtra[:], secret)
		copy(req.Data[:], secret)
		resp := &protocol.WinbinddResponse{ExtraData: secret}
		copy(resp.Data[:], secret)
		for _, summary := range []string{requestSummary(req), requestSummaryWithProtocol(req, 33), responseSummary(resp, secret)} {
			if strings.Contains(summary, string(secret)) || strings.Contains(summary, hex.EncodeToString(secret)) {
				t.Fatalf("command %d leaked payload in summary", command)
			}
		}
		if recordSecretRequestErr := recorder.RecordRequest(int(command), req, len(secret)); recordSecretRequestErr != nil {
			t.Fatal(recordSecretRequestErr)
		}
		if recordSecretResponseErr := recorder.RecordResponse(int(command), resp, secret); recordSecretResponseErr != nil {
			t.Fatal(recordSecretResponseErr)
		}
	}
	if closeRecorderErr := recorder.Close(); closeRecorderErr != nil {
		t.Fatal(closeRecorderErr)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.log"))
	if err != nil || len(files) != 1 {
		t.Fatalf("record files: %v, %v", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, secret) || bytes.Contains(data, []byte(hex.EncodeToString(secret))) || bytes.Contains(data, []byte("raw_hex=")) {
		t.Fatal("record contains sensitive payload")
	}
	info, err := os.Stat(files[0])
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("unsafe recording permissions: %v, %v", info, err)
	}
}

func TestSocketDebugOutputOmitsResponseBytes(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer closeSocketFixture(t, root)
	const name = "private/debug.jsonl"
	output := filepath.Join(root.Name(), name)
	logger, err := logging.NewLoggerWithOptions(logging.Options{
		DisableConsole: true,
		File:           &logging.FileOptions{Path: output},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer closeSocketFixture(t, logger)
	secret := []byte("synthetic-secret-session-key")
	response := &protocol.WinbinddResponse{StructVersion: 2, ExtraData: secret}
	copy(response.Data[256:], secret)
	server, err := NewServer(logger, "unused", &mockHandler{handleFunc: func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) { return response, nil }})
	if err != nil {
		t.Fatal(err)
	}
	server.SetDebugSocketRequests(true)
	client, peer := net.Pipe()
	defer closeSocketFixture(t, client)
	defer closeSocketFixture(t, peer)
	if deadlineErr := client.SetDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	done := make(chan struct{})
	go func() { defer close(done); server.handleConnection(peer) }()
	const frameSize = 2128
	request := make([]byte, frameSize)
	binary.LittleEndian.PutUint32(request[:4], frameSize)
	binary.LittleEndian.PutUint32(request[4:8], protocol.WinbindCmdPAMAuth)
	copy(request[800:], secret)
	if _, writeErr := client.Write(request); writeErr != nil {
		t.Fatal(writeErr)
	}
	if _, readFullErr := io.ReadFull(client, make([]byte, 4008+len(secret))); readFullErr != nil {
		t.Fatal(readFullErr)
	}
	if closeErr := client.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	<-done
	if closeLoggerErr := logger.Close(); closeLoggerErr != nil {
		t.Fatal(closeLoggerErr)
	}
	data, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("Payload:")) {
		t.Fatal("debug path was not exercised")
	}
	for _, representation := range []string{
		string(secret), hex.EncodeToString(secret),
		fmt.Sprintf("%d", secret[:8]), fmt.Sprintf("%d", secret[8:16]),
	} {
		if strings.Contains(string(data), representation) {
			t.Fatal("debug log leaked response bytes")
		}
	}
}
