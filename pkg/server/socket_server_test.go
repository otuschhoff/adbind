package server

import (
	"bufio"
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

// mockHandler is a test implementation of RequestHandler
type mockHandler struct {
	handleFunc func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

func (m *mockHandler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if m.handleFunc != nil {
		return m.handleFunc(req)
	}
	return &protocol.WinbinddResponse{
		Result: protocol.WINBINDD_OK,
	}, nil
}

func TestNewServer(t *testing.T) {
	handler := &mockHandler{}
	socketPath := "/tmp/test.sock"

	server, err := NewServer(socketPath, handler)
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
	server, _ := NewServer("/tmp/test.sock", handler)

	err := server.Stop()
	if err != nil {
		t.Errorf("Stop() with no listener unexpected error: %v", err)
	}
}

func TestRequestHandler_Interface(t *testing.T) {
	// Verify mockHandler implements RequestHandler interface
	var _ RequestHandler = (*mockHandler)(nil)
}

func TestMockHandler_ReturnsOK(t *testing.T) {
	handler := &mockHandler{}

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_PING,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest() unexpected error: %v", err)
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("HandleRequest() Result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}
}

func TestMockHandler_CustomFunction(t *testing.T) {
	called := false
	handler := &mockHandler{
		handleFunc: func(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
			called = true
			return &protocol.WinbinddResponse{
				Result: protocol.WINBINDD_ERROR,
			}, nil
		},
	}

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_PING,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest() unexpected error: %v", err)
	}

	if !called {
		t.Error("HandleRequest() custom function was not called")
	}

	if resp.Result != protocol.WINBINDD_ERROR {
		t.Errorf("HandleRequest() Result = %d, want %d", resp.Result, protocol.WINBINDD_ERROR)
	}
}

func TestCmdName_KnownCommands(t *testing.T) {
	tests := []struct {
		cmd  uint32
		want string
	}{
		{cmd: protocol.WINBINDD_DOMAIN_INFO, want: "WINBINDD_DOMAIN_INFO"},
		{cmd: protocol.WINBINDD_DSGETDCNAME, want: "WINBINDD_DSGETDCNAME"},
		{cmd: protocol.WINBINDD_GETDCNAME, want: "WINBINDD_GETDCNAME"},
		{cmd: protocol.WINBINDD_XIDS_TO_SIDS, want: "WINBINDD_XIDS_TO_SIDS"},
		{cmd: protocol.WINBINDD_CHECK_MACHACC, want: "WINBINDD_LOOKUPRIDS"},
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
	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_ALLOCATE_UID}
	copy(req.Agent[:], []byte("wbinfo\x00"))

	if got := cmdNameForRequest(req); got != "WINBINDD_NETBIOS_NAME" {
		t.Fatalf("cmdNameForRequest(cmd43 compat) = %q, want %q", got, "WINBINDD_NETBIOS_NAME")
	}
}

func TestCmdNameForRequest_Cmd43NonCompatKeepsAllocateUID(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_ALLOCATE_UID}
	copy(req.Agent[:], []byte("service-account\x00"))

	if got := cmdNameForRequest(req); got != "WINBINDD_ALLOCATE_UID" {
		t.Fatalf("cmdNameForRequest(cmd43 non-compat) = %q, want %q", got, "WINBINDD_ALLOCATE_UID")
	}
}

func TestCmdNameForRequestWithProtocol_Cmd13Proto31UsesPamAuth(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_LOOKUPNAME}

	if got := cmdNameForRequestWithProtocol(req, 31); got != "WINBINDD_PAM_AUTH" {
		t.Fatalf("cmdNameForRequestWithProtocol(cmd13, proto31) = %q, want %q", got, "WINBINDD_PAM_AUTH")
	}
}

func TestRequestSummaryWithProtocol_Cmd13Proto31UsesPamAuth(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_LOOKUPNAME}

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

func TestReadXIDsToSIDsSideband_Valid(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	want := []byte("G7001\n\x00")
	go func() {
		_, _ = clientConn.Write(want)
	}()

	got := readXIDsToSIDsSideband(serverConn, bufio.NewReader(serverConn))
	if !bytes.Equal(got, want) {
		t.Fatalf("readXIDsToSIDsSideband() = %q, want %q", got, want)
	}
}

func TestReadXIDsToSIDsSideband_InvalidPrefix(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte("X7001\n\x00"))
	}()

	got := readXIDsToSIDsSideband(serverConn, bufio.NewReader(serverConn))
	if len(got) != 0 {
		t.Fatalf("readXIDsToSIDsSideband() = %q, want nil", got)
	}
}

func TestReadLookupRIDSSideband_Valid(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	want := []byte("7507\n\x00")
	go func() {
		_, _ = clientConn.Write(want)
	}()

	got := readLookupRIDSSideband(serverConn, bufio.NewReader(serverConn))
	if !bytes.Equal(got, want) {
		t.Fatalf("readLookupRIDSSideband() = %q, want %q", got, want)
	}
}

func TestReadLookupRIDSSideband_InvalidToken(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte("75x7\n\x00"))
	}()

	got := readLookupRIDSSideband(serverConn, bufio.NewReader(serverConn))
	if len(got) != 0 {
		t.Fatalf("readLookupRIDSSideband() = %q, want nil", got)
	}
}

func TestReadRequestSidebandSIDToUID_Valid(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	want := []byte("S-1-5-21-5-7-6-7507\n\x00")
	go func() {
		_, _ = clientConn.Write(want)
	}()

	got := readRequestSideband(serverConn, bufio.NewReader(serverConn), protocol.WINBINDD_PING)
	if !bytes.Equal(got, want) {
		t.Fatalf("readRequestSideband(cmd25) = %q, want %q", got, want)
	}
}

func TestReadRequestSidebandSIDToUID_InvalidPrefix(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte("U10001\n\x00"))
	}()

	got := readRequestSideband(serverConn, bufio.NewReader(serverConn), protocol.WINBINDD_PING)
	if len(got) != 0 {
		t.Fatalf("readRequestSideband(cmd25 invalid) = %q, want nil", got)
	}
}

func TestReadRequestSidebandCmd46SidAliases_Valid(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	want := []byte("S-1-5-21-5-7-6-7507\n\x00")
	go func() {
		_, _ = clientConn.Write(want)
	}()

	got := readRequestSideband(serverConn, bufio.NewReader(serverConn), 46)
	if !bytes.Equal(got, want) {
		t.Fatalf("readRequestSideband(cmd46) = %q, want %q", got, want)
	}
}

func TestReadRequestSidebandCmd46SidAliases_InvalidPrefix(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		_, _ = clientConn.Write([]byte("U10001\n\x00"))
	}()

	got := readRequestSideband(serverConn, bufio.NewReader(serverConn), 46)
	if len(got) != 0 {
		t.Fatalf("readRequestSideband(cmd46 invalid) = %q, want nil", got)
	}
}

func TestRequestSummaryCmd25SIDToUIDName(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_PING}
	req.ExtraData = []byte("S-1-5-21-5-7-6-7507\n\x00")

	summary := requestSummary(req)
	if !strings.Contains(summary, "Cmd:        25 (WINBINDD_SID_TO_UID)") {
		t.Fatalf("requestSummary missing SID_TO_UID cmd name:\n%s", summary)
	}
}

func TestSetRecordSocketDirCreatesDirectory(t *testing.T) {
	tmp := t.TempDir()
	server, err := NewServer("/tmp/test.sock", &mockHandler{})
	if err != nil {
		t.Fatalf("NewServer() error: %v", err)
	}

	recordDir := filepath.Join(tmp, "sock-records", "nested")
	if err := server.SetRecordSocketDir(recordDir); err != nil {
		t.Fatalf("SetRecordSocketDir() error: %v", err)
	}
	if server.recordDir == "" {
		t.Fatal("SetRecordSocketDir() did not set server.recordDir")
	}
	if _, err := os.Stat(server.recordDir); err != nil {
		t.Fatalf("record directory not created: %v", err)
	}
}

func TestSocketConversationRecorderWritesConversationFile(t *testing.T) {
	dir := t.TempDir()
	recorder, err := newSocketConversationRecorder(dir, nil)
	if err != nil {
		t.Fatalf("newSocketConversationRecorder() error: %v", err)
	}
	if recorder == nil {
		t.Fatal("newSocketConversationRecorder() returned nil recorder")
	}

	req := &protocol.WinbinddRequest{Length: 2128, Cmd: protocol.WINBINDD_PING}
	resp := &protocol.WinbinddResponse{Result: protocol.WINBINDD_OK, StructVersion: 2}
	respRaw, err := resp.Serialize()
	if err != nil {
		t.Fatalf("Serialize() error: %v", err)
	}

	if err := recorder.RecordRequest(1, req, []byte{0x01, 0x02, 0x03}); err != nil {
		t.Fatalf("RecordRequest() error: %v", err)
	}
	if err := recorder.RecordResponse(1, resp, respRaw); err != nil {
		t.Fatalf("RecordResponse() error: %v", err)
	}
	if err := recorder.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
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
