//go:build !windows

// Package server implements the Unix domain socket server for winbindd protocol communication.
// It handles incoming connections from NSS/PAM libraries and routes requests to handlers.
package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// Server represents a Unix domain socket server that accepts winbindd protocol connections.
type Server struct {
	logger *logging.Logger

	socketPath      string
	listener        net.Listener
	handler         RequestHandler
	createdSock     bool
	createdDir      bool
	debugSetup      bool
	debugReq        bool
	recordDir       string
	records         *logging.RecordRegistry
	work            *netutil.Work
	requestCounters *stats.RequestCounters
	stopOnce        sync.Once
	stopErr         error
	setupMu         sync.Mutex
	ops             *socketOperations
	restoreDir      string
}

// Admission returns the server's current request admission counters.
func (s *Server) Admission() netutil.AdmissionSnapshot { return s.work.Admission() }

// NewServer creates a new Unix domain socket server.
// The socketPath specifies where the Unix socket will be created.
// The handler processes all incoming winbindd requests.
func NewServer(appLogger *logging.Logger, socketPath string, handler RequestHandler) (*Server, error) {
	return NewServerWithLimits(appLogger, socketPath, handler, netutil.Limits{}, nil)
}

// NewServerWithLimits creates an unbound Unix server with explicit admission limits.
func NewServerWithLimits(appLogger *logging.Logger, socketPath string, handler RequestHandler, limits netutil.Limits, counters *stats.RequestCounters) (*Server, error) {
	return &Server{
		logger:          appLogger,
		socketPath:      socketPath,
		handler:         handler,
		work:            netutil.NewWork(limits),
		requestCounters: counters,
		ops:             defaultSocketOperations(),
	}, nil
}

// NewServerWithListener creates a server using a pre-bound listener (e.g., systemd socket activation).
func NewServerWithListener(appLogger *logging.Logger, socketPath string, handler RequestHandler, listener net.Listener) (*Server, error) {
	return NewServerWithListenerAndLimits(appLogger, socketPath, handler, listener, netutil.Limits{}, nil)
}

// NewServerWithListenerAndLimits creates a Unix server from a pre-bound listener with explicit limits.
func NewServerWithListenerAndLimits(appLogger *logging.Logger, socketPath string, handler RequestHandler, listener net.Listener, limits netutil.Limits, counters *stats.RequestCounters) (*Server, error) {
	return &Server{
		logger:          appLogger,
		socketPath:      socketPath,
		listener:        listener,
		handler:         handler,
		work:            netutil.NewWork(limits),
		requestCounters: counters,
		ops:             defaultSocketOperations(),
	}, nil
}

// SetDebugSocketSetup enables verbose logging for socket setup actions.
func (s *Server) SetDebugSocketSetup(enabled bool) {
	s.debugSetup = enabled
}

// SetDebugSocketRequests enables verbose request/response logging.
func (s *Server) SetDebugSocketRequests(enabled bool) {
	s.debugReq = enabled
}

// SetRecordSocketDir configures metadata-only recording before the server starts.
// A nonempty directory requires the shared runtime registry.
func (s *Server) SetRecordSocketDir(dir string, records *logging.RecordRegistry) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		s.recordDir = ""
		s.records = nil
		return nil
	}
	if records == nil {
		return fmt.Errorf("socket recording requires a registry")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("failed to resolve record-socket dir: %w", err)
	}
	if err := logging.PrepareRecordDir(absDir); err != nil {
		return fmt.Errorf("failed to create record-socket dir %s: %w", absDir, err)
	}
	s.recordDir = absDir
	s.records = records
	return nil
}

// Start begins listening on the Unix socket and accepting connections.
// This method blocks until an error occurs. It creates the socket directory
// if needed and removes any existing socket file.
func (s *Server) Start() error {
	listener, err := s.prepareListener()
	if err != nil {
		return err
	}
	return s.acceptLoop(listener)
}

// handleConnection handles a single client connection
const winbindConnectionBytes = 6 << 20

// Keep smaller replies on one write; segment larger replies to avoid copying
// their extra data into a second buffer.
const winbindSegmentedExtraThreshold = 32 << 10

// QueryAdapter reuses the existing codec without its historical socket setup.
// It is only for the translated legacy endpoint, not a native/SSSD profile.
func (s *Server) QueryAdapter() QueryAdapter {
	return QueryAdapter{ConnectionBytes: winbindConnectionBytes, Serve: func(ctx context.Context, conn net.Conn) error {
		s.serveConnection(ctx, conn)
		return nil
	}}
}

func (s *Server) handleConnection(conn net.Conn) {
	defer closeSocketConnection(s.logger, conn)
	// Reserve the bounded request, response and decode working set per connection.
	if !s.work.Acquire(winbindConnectionBytes) {
		return
	}
	defer s.work.Release(winbindConnectionBytes)
	s.serveConnection(s.work.Context, conn)
}

func closeSocketConnection(appLogger *logging.Logger, conn net.Conn) {
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		appLogger.Debugf("Error closing socket connection: %v", err)
	}
}

func readWinbindFrame(appLogger *logging.Logger, reader *bufio.Reader) []byte {
	var header [4]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		if !errors.Is(err, io.EOF) {
			appLogger.Infof("Error reading length: %v", err)
		}
		return nil
	}
	length := binary.LittleEndian.Uint32(header[:])
	if length < 4 || length > 1<<20 {
		appLogger.Infof("Invalid request length: %d", length)
		return nil
	}
	data := make([]byte, length)
	copy(data, header[:])
	if _, err := io.ReadFull(reader, data[4:]); err != nil {
		appLogger.Infof("Error reading request data: %v", err)
		return nil
	}
	_, extraOffset, native := protocol.NativeRequestLayout(length)
	if !native {
		return data
	}
	extraLen := binary.LittleEndian.Uint32(data[extraOffset : extraOffset+4])
	if extraLen > protocol.WinbindMaxExtraData-length {
		return nil
	}
	if extraLen == 0 {
		return data
	}
	extra := make([]byte, extraLen)
	if _, err := io.ReadFull(reader, extra); err != nil {
		return nil
	}
	return append(data, extra...)
}

func (s *Server) serveConnection(parent context.Context, conn net.Conn) {
	reader := bufio.NewReader(conn)
	recorder := s.startSocketRecording(conn)
	defer closeSocketRecorder(s.logger, recorder)

	responseCounter := 0
	for {
		if err := conn.SetReadDeadline(time.Now().Add(s.work.Limits.IOTimeout)); err != nil {
			s.logger.Debugf("Error setting winbind request read deadline: %v", err)
			return
		}
		responseCounter++
		// Read request length first (4 bytes)
		if s.debugReq {
			s.logger.Infof("[SOCK-REQ] Waiting for next request... (#%d)", responseCounter)
		}
		requestData := readWinbindFrame(s.logger, reader)
		if requestData == nil {
			return
		}

		req, requestOnWire := parseSocketRequest(s.logger, conn, reader, requestData)
		if req == nil {
			return
		}
		if err := recorder.RecordRequest(responseCounter, req, requestOnWire); err != nil {
			s.logger.Infof("Socket recorder write request failed, disabling recorder: %v", err)
			closeSocketRecorder(s.logger, recorder)
		}

		resp := s.dispatchWinbindRequest(parent, req)
		if !s.sendWinbindResponse(conn, recorder, responseCounter, resp) {
			return
		}
	}
}

func appendRequestSideband(appLogger *logging.Logger, conn net.Conn, reader *bufio.Reader, req *protocol.WinbinddRequest, requestOnWire []byte) []byte {
	sideband := readRequestSideband(appLogger, conn, reader, req.Cmd)
	size := len(sideband)
	if size == 0 || size > maxSidebandBytes {
		return requestOnWire
	}
	req.ExtraData = sideband
	req.ExtraLen = uint32(size)
	return append(requestOnWire, sideband...)
}

func parseSocketRequest(appLogger *logging.Logger, conn net.Conn, reader *bufio.Reader, data []byte) (*protocol.WinbinddRequest, []byte) {
	req, err := protocol.ParseRequest(data)
	if err != nil {
		appLogger.Infof("Error parsing request: %v", err)
		return nil, nil
	}
	wire := append([]byte(nil), data...)
	if req.ExtraLen == 0 {
		wire = appendRequestSideband(appLogger, conn, reader, req, wire)
	}
	return req, wire
}

func (s *Server) startSocketRecording(conn net.Conn) *socketConversationRecorder {
	if s.recordDir == "" {
		return nil
	}
	recorder, err := newSocketConversationRecorder(s.recordDir, conn, s.records)
	if err != nil {
		s.logger.Infof("Socket conversation recording disabled for this connection: %v", err)
		return nil
	}
	return recorder
}

func closeSocketRecorder(appLogger *logging.Logger, recorder *socketConversationRecorder) {
	if err := recorder.Close(); err != nil {
		appLogger.Infof("Socket recorder close failed: %v", err)
	}
}

func (s *Server) dispatchWinbindRequest(
	parent context.Context,
	req *protocol.WinbinddRequest,
) *protocol.WinbinddResponse {
	if s.debugReq {
		s.logger.Infof("[SOCK-REQ] Received command: %d from PID: %d", req.Cmd, req.Pid)
		s.logger.Infof("[SOCK-REQ] Request: %s", requestSummaryWithProtocol(req, s.effectiveProtocolVersion()))
	}

	// Handle request
	ctx, cancel := context.WithTimeout(parent, s.work.Limits.RequestTimeout)
	resp, err := handleRequestContext(ctx, s.handler, req, s.requestCounters)
	cancel()
	if err != nil {
		s.logger.Infof("Error handling request: %v", err)
		if resp == nil {
			resp = &protocol.WinbinddResponse{
				Result:        protocol.WinbindResultError,
				StructVersion: 2,
			}
		}
	}
	return resp
}

func (s *Server) sendWinbindResponse(
	conn net.Conn,
	recorder *socketConversationRecorder,
	sequence int,
	resp *protocol.WinbinddResponse,
) bool {
	if resp == nil || len(resp.ExtraData) > protocol.WinbindMaxExtraData {
		return false
	}
	if len(resp.ExtraData) >= winbindSegmentedExtraThreshold && recorder == nil && !s.debugReq {
		return s.writeSegmentedWinbindResponse(conn, resp)
	}

	// Send response
	if s.debugReq {
		s.logger.Infof("[SOCK-REQ] Response #%d - Before Serialize(), resp.Result=%d", sequence, resp.Result)
	}
	respData, err := resp.Serialize()
	if err != nil {
		s.logger.Infof("Error serializing response: %v", err)
		return false
	}
	if err := recorder.RecordResponse(sequence, resp, respData); err != nil {
		s.logger.Infof("Socket recorder write response failed, disabling recorder: %v", err)
		closeSocketRecorder(s.logger, recorder)
	}
	if s.debugReq {
		s.logger.Infof("[SOCK-REQ] Response #%d: %s", sequence, responseSummary(resp, respData))
	}
	return s.writeWinbindResponse(conn, respData)
}

func (s *Server) writeSegmentedWinbindResponse(conn net.Conn, resp *protocol.WinbinddResponse) bool {
	header, err := resp.EncodeHeader()
	if err != nil {
		s.logger.Infof("Error serializing response: %v", err)
		return false
	}
	if !s.setWinbindWriteDeadline(conn) {
		return false
	}
	// The handler hands off the reply; none of its slices outlive this write.
	return s.writeWinbindPart(conn, header[:]) &&
		s.writeWinbindPart(conn, resp.Data[:]) &&
		s.writeWinbindPart(conn, resp.ExtraData)
}

func (s *Server) setWinbindWriteDeadline(conn net.Conn) bool {
	if err := conn.SetWriteDeadline(time.Now().Add(s.work.Limits.IOTimeout)); err != nil {
		s.logger.Debugf("Error setting winbind response write deadline: %v", err)
		return false
	}
	return true
}

func (s *Server) writeWinbindResponse(conn net.Conn, data []byte) bool {
	return s.setWinbindWriteDeadline(conn) && s.writeWinbindPart(conn, data)
}

func (s *Server) writeWinbindPart(conn net.Conn, data []byte) bool {
	for written := 0; written < len(data); {
		n, err := conn.Write(data[written:])
		if err == nil && n == 0 {
			err = io.ErrNoProgress
		}
		if err != nil {
			s.logger.Infof("Error writing response: %v", err)
			return false
		}
		written += n
		if s.debugReq {
			s.logger.Infof("[SOCK-REQ] Wrote %d bytes, total %d/%d", n, written, len(data))
		}
	}
	return true
}
