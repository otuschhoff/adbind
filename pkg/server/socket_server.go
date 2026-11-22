//go:build !windows

// Package server implements the Unix domain socket server for winbindd protocol communication.
// It handles incoming connections from NSS/PAM libraries and routes requests to handlers.
package server

import (
	"bufio"
	"context"
	"encoding/binary"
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
)

// Server represents a Unix domain socket server that accepts winbindd protocol connections.
type Server struct {
	socketPath  string
	listener    net.Listener
	handler     RequestHandler
	createdSock bool
	createdDir  bool
	debugSetup  bool
	debugReq    bool
	recordDir   string
	work        *netutil.Work
	stopOnce    sync.Once
	stopErr     error
	setupMu     sync.Mutex
	ops         *socketOperations
	restoreDir  string
}

// Admission returns the server's current request admission counters.
func (s *Server) Admission() netutil.AdmissionSnapshot { return s.work.Admission() }

// NewServer creates a new Unix domain socket server.
// The socketPath specifies where the Unix socket will be created.
// The handler processes all incoming winbindd requests.
func NewServer(socketPath string, handler RequestHandler) (*Server, error) {
	return NewServerWithLimits(socketPath, handler, netutil.Limits{})
}

// NewServerWithLimits creates an unbound Unix server with explicit admission limits.
func NewServerWithLimits(socketPath string, handler RequestHandler, limits netutil.Limits) (*Server, error) {
	return &Server{
		socketPath: socketPath,
		handler:    handler,
		work:       netutil.NewWork(limits),
		ops:        defaultSocketOperations(),
	}, nil
}

// NewServerWithListener creates a server using a pre-bound listener (e.g., systemd socket activation).
func NewServerWithListener(socketPath string, handler RequestHandler, listener net.Listener) (*Server, error) {
	return NewServerWithListenerAndLimits(socketPath, handler, listener, netutil.Limits{})
}

// NewServerWithListenerAndLimits creates a Unix server from a pre-bound listener with explicit limits.
func NewServerWithListenerAndLimits(socketPath string, handler RequestHandler, listener net.Listener, limits netutil.Limits) (*Server, error) {
	return &Server{
		socketPath: socketPath,
		listener:   listener,
		handler:    handler,
		work:       netutil.NewWork(limits),
		ops:        defaultSocketOperations(),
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

// SetRecordSocketDir enables per-connection socket conversation recording.
// Each accepted socket connection is written to one file in this directory.
func (s *Server) SetRecordSocketDir(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		s.recordDir = ""
		return nil
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("failed to resolve record-socket dir: %v", err)
	}
	if err := logging.PrepareRecordDir(absDir); err != nil {
		return fmt.Errorf("failed to create record-socket dir %s: %v", absDir, err)
	}
	s.recordDir = absDir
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

// QueryAdapter reuses the existing codec without its historical socket setup.
// It is only for the translated legacy endpoint, not a native/SSSD profile.
func (s *Server) QueryAdapter() QueryAdapter {
	return QueryAdapter{ConnectionBytes: winbindConnectionBytes, Serve: func(ctx context.Context, conn net.Conn) error {
		s.serveConnection(ctx, conn)
		return nil
	}}
}

func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()
	// Reserve the bounded request, response and decode working set per connection.
	if !s.work.Acquire(winbindConnectionBytes) {
		return
	}
	defer s.work.Release(winbindConnectionBytes)
	s.serveConnection(s.work.Context, conn)
}

func (s *Server) serveConnection(parent context.Context, conn net.Conn) {
	const maxResponseExtraBytes = 1 << 20
	reader := bufio.NewReader(conn)

	var recorder *socketConversationRecorder
	if s.recordDir != "" {
		rec, err := newSocketConversationRecorder(s.recordDir, conn)
		if err != nil {
			logging.Infof("Socket conversation recording disabled for this connection: %v", err)
		} else {
			recorder = rec
		}
	}
	if recorder != nil {
		defer func() {
			if err := recorder.Close(); err != nil {
				logging.Infof("Socket recorder close failed: %v", err)
			}
		}()
	}

	responseCounter := 0
	for {
		if err := conn.SetReadDeadline(time.Now().Add(s.work.Limits.IOTimeout)); err != nil {
			logging.Debugf("Error setting winbind request read deadline: %v", err)
			return
		}
		responseCounter++
		// Read request length first (4 bytes)
		if s.debugReq {
			logging.Infof("[SOCK-REQ] Waiting for next request... (#%d)", responseCounter)
		}
		lengthBuf := make([]byte, 4)
		_, err := io.ReadFull(reader, lengthBuf)
		if err != nil {
			if err != io.EOF {
				logging.Infof("Error reading length: %v", err)
			}
			return
		}

		// Read the rest of the request based on length
		// The length includes the length field itself
		length := uint32(lengthBuf[0]) | uint32(lengthBuf[1])<<8 |
			uint32(lengthBuf[2])<<16 | uint32(lengthBuf[3])<<24

		if length < 4 || length > 1048576 { // Sanity check
			logging.Infof("Invalid request length: %d", length)
			return
		}

		// Read remaining data
		remainingLen := length - 4
		requestData := make([]byte, length)
		copy(requestData, lengthBuf)

		if remainingLen > 0 {
			_, err = io.ReadFull(reader, requestData[4:])
			if err != nil {
				logging.Infof("Error reading request data: %v", err)
				return
			}
		}

		_, extraOffset, native := protocol.NativeRequestLayout(length)
		if native {
			extraLen := binary.LittleEndian.Uint32(requestData[extraOffset : extraOffset+4])
			if extraLen > protocol.WINBINDD_MAX_EXTRA_DATA-length {
				return
			}
			if extraLen > 0 {
				extra := make([]byte, extraLen)
				if _, readFullErr := io.ReadFull(reader, extra); readFullErr != nil {
					return
				}
				requestData = append(requestData, extra...)
			}
		}

		// Parse request
		req, err := protocol.ParseRequest(requestData)
		if err != nil {
			logging.Infof("Error parsing request: %v", err)
			return
		}

		requestOnWire := append([]byte(nil), requestData...)
		if req.ExtraLen == 0 {
			if sideband := readRequestSideband(conn, reader, req.Cmd); len(sideband) > 0 {
				req.ExtraData = sideband
				req.ExtraLen = uint32(len(sideband))
				requestOnWire = append(requestOnWire, sideband...)
			}
		}
		if recorder != nil {
			if recordRequestErr := recorder.RecordRequest(responseCounter, req, requestOnWire); recordRequestErr != nil {
				logging.Infof("Socket recorder write request failed, disabling recorder: %v", recordRequestErr)
				_ = recorder.Close()
				recorder = nil
			}
		}

		if s.debugReq {
			logging.Infof("[SOCK-REQ] Received command: %d from PID: %d", req.Cmd, req.Pid)
			logging.Infof("[SOCK-REQ] Request: %s", requestSummaryWithProtocol(req, s.effectiveProtocolVersion()))
		}

		// Handle request
		ctx, cancel := context.WithTimeout(parent, s.work.Limits.RequestTimeout)
		resp, err := handleRequestContext(ctx, s.handler, req)
		cancel()
		if err != nil {
			logging.Infof("Error handling request: %v", err)
			if resp == nil {
				resp = &protocol.WinbinddResponse{
					Result:        protocol.WINBINDD_ERROR,
					StructVersion: 2,
				}
			}
		}
		if resp == nil {
			return
		}
		if len(resp.ExtraData) > maxResponseExtraBytes {
			return
		}

		// Send response
		if s.debugReq {
			logging.Infof("[SOCK-REQ] Response #%d - Before Serialize(), resp.Result=%d", responseCounter, resp.Result)
		}
		respData, err := resp.Serialize()
		if err != nil {
			logging.Infof("Error serializing response: %v", err)
			return
		}
		if recorder != nil {
			if err := recorder.RecordResponse(responseCounter, resp, respData); err != nil {
				logging.Infof("Socket recorder write response failed, disabling recorder: %v", err)
				_ = recorder.Close()
				recorder = nil
			}
		}
		if s.debugReq {
			logging.Infof("[SOCK-REQ] Response #%d: %s", responseCounter, responseSummary(resp, respData))
		}

		if err := conn.SetWriteDeadline(time.Now().Add(s.work.Limits.IOTimeout)); err != nil {
			logging.Debugf("Error setting winbind response write deadline: %v", err)
			return
		}
		written := 0
		for written < len(respData) {
			n, err := conn.Write(respData[written:])
			if err == nil && n == 0 {
				err = io.ErrNoProgress
			}
			if err != nil {
				logging.Infof("Error writing response: %v", err)
				return
			}
			written += n
			if s.debugReq {
				logging.Infof("[SOCK-REQ] Wrote %d bytes, total %d/%d", n, written, len(respData))
			}
		}

		// Continue serving more requests on this connection
	}
}
