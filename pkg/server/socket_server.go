// Package server implements the Unix domain socket server for winbindd protocol communication.
// It handles incoming connections from NSS/PAM libraries and routes requests to handlers.
package server

import (
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/quark/adbind/pkg/protocol"
)

// Server represents a Unix domain socket server that accepts winbindd protocol connections.
type Server struct {
	socketPath  string
	listener    net.Listener
	handler     RequestHandler
	chownHelper string
	createdSock bool
	debugSetup  bool
	debugReq    bool
}

// RequestHandler defines the interface for handling winbindd requests.
// Implementations must process requests and return appropriate responses.
type RequestHandler interface {
	HandleRequest(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

// NewServer creates a new Unix domain socket server.
// The socketPath specifies where the Unix socket will be created.
// The handler processes all incoming winbindd requests.
func NewServer(socketPath string, handler RequestHandler) (*Server, error) {
	return &Server{
		socketPath: socketPath,
		handler:    handler,
	}, nil
}

// NewServerWithListener creates a server using a pre-bound listener (e.g., systemd socket activation).
func NewServerWithListener(socketPath string, handler RequestHandler, listener net.Listener) (*Server, error) {
	return &Server{
		socketPath: socketPath,
		listener:   listener,
		handler:    handler,
	}, nil
}

// SetSocketChownHelper configures a setuid helper used to chown the socket.
func (s *Server) SetSocketChownHelper(path string) {
	s.chownHelper = path
}

// SetDebugSocketSetup enables verbose logging for socket setup actions.
func (s *Server) SetDebugSocketSetup(enabled bool) {
	s.debugSetup = enabled
}

// SetDebugSocketRequests enables verbose request/response logging.
func (s *Server) SetDebugSocketRequests(enabled bool) {
	s.debugReq = enabled
}

// Start begins listening on the Unix socket and accepting connections.
// This method blocks until an error occurs. It creates the socket directory
// if needed and removes any existing socket file.
func (s *Server) Start() error {
	if s.listener != nil {
		if s.debugSetup {
			log.Printf("Socket setup: using systemd listener for %s", s.socketPath)
		}
		log.Printf("Unix socket server listening (systemd): %s", s.socketPath)
		return s.acceptLoop(s.listener)
	}

	// Create directory if it doesn't exist
	dir := filepath.Dir(s.socketPath)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		if s.debugSetup {
			log.Printf("Socket setup: mkdir %s (0775)", dir)
		}
		if err := os.MkdirAll(dir, 0775); err != nil {
			return fmt.Errorf("failed to create socket directory: %v", err)
		}
	} else if s.debugSetup {
		log.Printf("Socket setup: parent dir %s already exists", dir)
	}

	// Create Unix socket listener
	if s.debugSetup {
		log.Printf("Socket setup: listen unix %s", s.socketPath)
	}
	listener, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("failed to create listener: %v", err)
	}
	s.createdSock = true
	if s.chownHelper != "" {
		if s.debugSetup {
			log.Printf("Socket setup: run helper %s %s", s.chownHelper, s.socketPath)
		}
		s.warnIfHelperNotSetuid()
		if err := s.runChownHelper(); err != nil {
			listener.Close()
			return fmt.Errorf("failed to run socket chown helper: %v", err)
		}
	} else if s.debugSetup {
		log.Printf("Socket setup: helper not configured")
	}

	// Set socket permissions when no helper is configured.
	if s.chownHelper == "" {
		if s.debugSetup {
			log.Printf("Socket setup: chmod %s (0666)", s.socketPath)
		}
		if err := os.Chmod(s.socketPath, 0666); err != nil {
			listener.Close()
			return fmt.Errorf("failed to set socket permissions: %v", err)
		}
	} else if s.debugSetup {
		log.Printf("Socket setup: skip chmod; helper configured")
	}

	s.listener = listener
	log.Printf("Unix socket server listening on: %s", s.socketPath)

	return s.acceptLoop(listener)
}

// Stop stops the server by closing the Unix socket listener.
// It returns any error encountered while closing the listener.
func (s *Server) Stop() error {
	var firstErr error
	if s.listener != nil {
		if err := s.listener.Close(); err != nil {
			firstErr = err
		}
	}
	if s.createdSock {
		if err := os.Remove(s.socketPath); err != nil && !os.IsNotExist(err) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (s *Server) acceptLoop(listener net.Listener) error {
	// Accept connections
	for {
		conn, err := listener.Accept()
		if err != nil {
			log.Printf("Accept error: %v", err)
			continue
		}

		go s.handleConnection(conn)
	}
}

func (s *Server) runChownHelper() error {
	if s.chownHelper == "" {
		return fmt.Errorf("socket chown helper not configured")
	}
	cmd := exec.Command(s.chownHelper, s.socketPath)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func (s *Server) warnIfHelperNotSetuid() {
	if os.Geteuid() == 0 {
		return
	}
	info, err := os.Stat(s.chownHelper)
	if err != nil {
		log.Printf("Warning: cannot stat socket chown helper %s: %v", s.chownHelper, err)
		return
	}
	if info.Mode()&os.ModeSetuid == 0 {
		log.Printf("Warning: socket chown helper %s is not setuid; root ownership will not be applied", s.chownHelper)
		return
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if ok && stat.Uid != 0 {
		log.Printf("Warning: socket chown helper %s is not owned by root", s.chownHelper)
	}
}

// handleConnection handles a single client connection
func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()

	for {
		// Read request length first (4 bytes)
		lengthBuf := make([]byte, 4)
		_, err := io.ReadFull(conn, lengthBuf)
		if err != nil {
			if err != io.EOF {
				log.Printf("Error reading length: %v", err)
			}
			return
		}

		// Read the rest of the request based on length
		// The length includes the length field itself
		length := uint32(lengthBuf[0]) | uint32(lengthBuf[1])<<8 |
			uint32(lengthBuf[2])<<16 | uint32(lengthBuf[3])<<24

		if length < 4 || length > 1048576 { // Sanity check
			log.Printf("Invalid request length: %d", length)
			return
		}

		// Read remaining data
		remainingLen := length - 4
		requestData := make([]byte, length)
		copy(requestData, lengthBuf)

		if remainingLen > 0 {
			_, err = io.ReadFull(conn, requestData[4:])
			if err != nil {
				log.Printf("Error reading request data: %v", err)
				return
			}
		}

		// Parse request
		req, err := protocol.ParseRequest(requestData)
		if err != nil {
			log.Printf("Error parsing request: %v", err)
			return
		}

		log.Printf("Received command: %d from PID: %d", req.Cmd, req.Pid)
		if s.debugReq {
			log.Printf("Socket request: %s", requestSummary(req))
		}

		// Handle request
		resp, err := s.handler.HandleRequest(req)
		if err != nil {
			log.Printf("Error handling request: %v", err)
			resp = &protocol.WinbinddResponse{
				Result: protocol.WINBINDD_ERROR,
			}
		}

		// Send response
		respData, err := resp.Serialize()
		if err != nil {
			log.Printf("Error serializing response: %v", err)
			return
		}
		if s.debugReq {
			log.Printf("Socket response: %s", responseSummary(resp, respData))
		}

		_, err = conn.Write(respData)
		if err != nil {
			log.Printf("Error writing response: %v", err)
			return
		}
	}
}

func requestSummary(req *protocol.WinbinddRequest) string {
	b := strings.Builder{}
	fstring := func(v []byte) string {
		return protocol.ExtractString(v)
	}
	b.WriteString(fmt.Sprintf("len=%d cmd=%d orig_cmd=%d pid=%d flags=0x%08x extra_len=%d ",
		req.Length, req.Cmd, req.OrigCmd, req.Pid, req.Flags, req.ExtraLen))
	b.WriteString(fmt.Sprintf("domain=%q user=%q group=%q uid=%d gid=%d ",
		fstring(req.Domain[:]), fstring(req.User[:]), fstring(req.Group[:]), req.UID, req.GID))
	b.WriteString(fmt.Sprintf("data=%q", fstring(req.Data[:])))
	if len(req.ExtraData) > 0 {
		b.WriteString(" extra=")
		b.WriteString(dumpBytes(req.ExtraData))
	}
	return b.String()
}

func responseSummary(resp *protocol.WinbinddResponse, respData []byte) string {
	b := strings.Builder{}
	b.WriteString(fmt.Sprintf("len=%d result=%d extra_len=%d ", resp.Length, resp.Result, resp.ExtraLen))
	b.WriteString(fmt.Sprintf("data=%q", protocol.ExtractString(resp.Data[:])))
	if len(resp.ExtraData) > 0 {
		b.WriteString(" extra=")
		b.WriteString(dumpBytes(resp.ExtraData))
	}
	b.WriteString(fmt.Sprintf(" raw=%s", dumpBytes(respData)))
	return b.String()
}

func dumpBytes(data []byte) string {
	const maxLen = 64
	if len(data) <= maxLen {
		return hex.EncodeToString(data)
	}
	return fmt.Sprintf("%s...(%d bytes)", hex.EncodeToString(data[:maxLen]), len(data))
}
