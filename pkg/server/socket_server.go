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
	createdSock bool
	createdDir  bool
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

	// Create directory with proper ownership (root:root 0755)
	dir := filepath.Dir(s.socketPath)
	if err := s.ensureSocketDir(dir); err != nil {
		return fmt.Errorf("failed to setup socket directory: %v", err)
	}

	// Create Unix socket listener
	if s.debugSetup {
		log.Printf("Socket setup: listen unix %s", s.socketPath)
	}

	// If not root, temporarily grant write access to directory
	needsChownBack := false
	if os.Geteuid() != 0 {
		currentUID := os.Getuid()
		if s.debugSetup {
			log.Printf("Socket setup: sudo chown %d:0 %s (temporary)", currentUID, dir)
		}
		cmd := exec.Command("sudo", "-n", "chown", fmt.Sprintf("%d:0", currentUID), dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to grant temporary directory access via sudo: %v: %s", err, output)
		}
		needsChownBack = true
	}

	listener, err := net.Listen("unix", s.socketPath)

	// Restore directory ownership if we changed it
	if needsChownBack {
		if s.debugSetup {
			log.Printf("Socket setup: sudo chown 0:0 %s (restore)", dir)
		}
		cmd := exec.Command("sudo", "-n", "chown", "0:0", dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			// Log but don't fail - socket creation is more important
			log.Printf("Warning: failed to restore directory ownership: %v: %s", err, output)
		}
	}

	if err != nil {
		return fmt.Errorf("failed to create listener: %v", err)
	}
	s.createdSock = true

	// Set socket permissions to 0777
	if s.debugSetup {
		log.Printf("Socket setup: chmod %s (0777)", s.socketPath)
	}
	if err := os.Chmod(s.socketPath, 0777); err != nil {
		listener.Close()
		return fmt.Errorf("failed to set socket permissions: %v", err)
	}

	// Change socket ownership to root:root
	if os.Geteuid() != 0 {
		if s.debugSetup {
			log.Printf("Socket setup: sudo chown 0:0 %s", s.socketPath)
		}
		cmd := exec.Command("sudo", "-n", "chown", "0:0", s.socketPath)
		if output, err := cmd.CombinedOutput(); err != nil {
			listener.Close()
			return fmt.Errorf("failed to set socket ownership via sudo: %v: %s", err, output)
		}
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
	if s.createdDir {
		dir := filepath.Dir(s.socketPath)
		if err := os.Remove(dir); err != nil && !os.IsNotExist(err) && firstErr == nil {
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

// ensureSocketDir ensures the socket parent directory exists with correct ownership and permissions.
// Directory must be owned by root:root with mode 0755.
// When running as non-root, it attempts to change ownership via passwordless sudo.
func (s *Server) ensureSocketDir(dir string) error {
	// Check if directory exists
	stat, err := os.Stat(dir)
	if os.IsNotExist(err) {
		// Directory doesn't exist, try to create it
		if os.Geteuid() == 0 {
			// Running as root, create directly
			if s.debugSetup {
				log.Printf("Socket setup: mkdir %s (0755, root:root)", dir)
			}
			if err := os.MkdirAll(dir, 0755); err != nil {
				return fmt.Errorf("failed to create directory: %v", err)
			}
			s.createdDir = true
			return nil
		}

		// Not running as root, use sudo to create and set ownership
		if s.debugSetup {
			log.Printf("Socket setup: sudo mkdir -p %s", dir)
		}
		cmd := exec.Command("sudo", "-n", "mkdir", "-p", dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to create directory via sudo (passwordless sudo required): %v: %s", err, output)
		}

		if s.debugSetup {
			log.Printf("Socket setup: sudo chmod 0755 %s", dir)
		}
		cmd = exec.Command("sudo", "-n", "chmod", "0755", dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to set directory permissions via sudo: %v: %s", err, output)
		}

		if s.debugSetup {
			log.Printf("Socket setup: sudo chown 0:0 %s", dir)
		}
		cmd = exec.Command("sudo", "-n", "chown", "0:0", dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to set directory ownership via sudo: %v: %s", err, output)
		}

		s.createdDir = true
		return nil
	}

	if err != nil {
		return fmt.Errorf("failed to stat directory: %v", err)
	}

	// Directory exists, check ownership and permissions
	if !stat.IsDir() {
		return fmt.Errorf("%s exists but is not a directory", dir)
	}

	sysStat, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("failed to get directory ownership info")
	}

	// Check if directory is owned by root:root with 0755 permissions
	expectedPerm := os.FileMode(0755)
	if sysStat.Uid != 0 || sysStat.Gid != 0 || stat.Mode().Perm() != expectedPerm {
		// Need to fix ownership/permissions
		if os.Geteuid() == 0 {
			// Running as root, fix directly
			if s.debugSetup {
				log.Printf("Socket setup: fixing %s ownership/permissions", dir)
			}
			if err := os.Chown(dir, 0, 0); err != nil {
				return fmt.Errorf("failed to chown directory: %v", err)
			}
			if err := os.Chmod(dir, 0755); err != nil {
				return fmt.Errorf("failed to chmod directory: %v", err)
			}
		} else {
			// Use sudo to fix
			if s.debugSetup {
				log.Printf("Socket setup: sudo chown 0:0 %s", dir)
			}
			cmd := exec.Command("sudo", "-n", "chown", "0:0", dir)
			if output, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("failed to fix directory ownership via sudo (passwordless sudo required): %v: %s", err, output)
			}

			if s.debugSetup {
				log.Printf("Socket setup: sudo chmod 0755 %s", dir)
			}
			cmd = exec.Command("sudo", "-n", "chmod", "0755", dir)
			if output, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("failed to fix directory permissions via sudo: %v: %s", err, output)
			}
		}
	} else if s.debugSetup {
		log.Printf("Socket setup: parent dir %s already has correct ownership/permissions", dir)
	}

	return nil
}

// handleConnection handles a single client connection
func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()

	for {
		// Read request length first (4 bytes)
		if s.debugReq {
			log.Printf("Waiting for next request...")
		}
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

		written := 0
		for written < len(respData) {
			n, err := conn.Write(respData[written:])
			if err != nil {
				log.Printf("Error writing response: %v", err)
				return
			}
			written += n
		}

		// Continue serving more requests on this connection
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
