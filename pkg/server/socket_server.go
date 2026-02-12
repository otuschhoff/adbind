// Package server implements the Unix domain socket server for winbindd protocol communication.
// It handles incoming connections from NSS/PAM libraries and routes requests to handlers.
package server

import (
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/quark/adbind/pkg/protocol"
)

// Server represents a Unix domain socket server that accepts winbindd protocol connections.
type Server struct {
	socketPath  string
	listener    net.Listener
	handler     RequestHandler
	chownHelper string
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

// Start begins listening on the Unix socket and accepting connections.
// This method blocks until an error occurs. It creates the socket directory
// if needed and removes any existing socket file.
func (s *Server) Start() error {
	if s.listener != nil {
		log.Printf("Unix socket server listening (systemd): %s", s.socketPath)
		return s.acceptLoop(s.listener)
	}

	// Create directory if it doesn't exist
	dir := filepath.Dir(s.socketPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create socket directory: %v", err)
	}

	// Remove existing socket file if present
	if err := os.RemoveAll(s.socketPath); err != nil {
		return fmt.Errorf("failed to remove existing socket: %v", err)
	}

	// Create Unix socket listener
	listener, err := net.Listen("unix", s.socketPath)
	if err != nil {
		return fmt.Errorf("failed to create listener: %v", err)
	}
	if s.chownHelper != "" {
		s.warnIfHelperNotSetuid()
		if err := s.runChownHelper(); err != nil {
			listener.Close()
			return fmt.Errorf("failed to run socket chown helper: %v", err)
		}
	}

	// Set socket permissions
	if err := os.Chmod(s.socketPath, 0666); err != nil {
		listener.Close()
		return fmt.Errorf("failed to set socket permissions: %v", err)
	}

	s.listener = listener
	log.Printf("Unix socket server listening on: %s", s.socketPath)

	return s.acceptLoop(listener)
}

// Stop stops the server by closing the Unix socket listener.
// It returns any error encountered while closing the listener.
func (s *Server) Stop() error {
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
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

		_, err = conn.Write(respData)
		if err != nil {
			log.Printf("Error writing response: %v", err)
			return
		}
	}
}
