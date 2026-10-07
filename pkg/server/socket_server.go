// Package server implements the Unix domain socket server for winbindd protocol communication.
// It handles incoming connections from NSS/PAM libraries and routes requests to handlers.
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
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"

	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

var winbindNameRe = regexp.MustCompile(`(?i)^winbind.*`)

type socketHolder struct {
	pid     int
	name    string
	cmdline string
}

type DeferredHandler struct {
	mu      sync.RWMutex
	handler RequestHandler
	ready   chan struct{}
}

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
}

func (s *Server) Admission() netutil.AdmissionSnapshot { return s.work.Admission() }

type socketConversationRecorder struct {
	file    *logging.PrivateRecord
	started time.Time
}

// RequestHandler defines the interface for handling winbindd requests.
// Implementations must process requests and return appropriate responses.
type RequestHandler interface {
	HandleRequest(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

type ContextRequestHandler interface {
	HandleRequestContext(context.Context, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
}

func handleRequestContext(ctx context.Context, handler RequestHandler, req *protocol.WinbinddRequest) (response *protocol.WinbinddResponse, err error) {
	started := time.Now()
	defer func() {
		stats.ObserveRequest("nss", time.Since(started), err, response == nil || response.Result != protocol.WINBINDD_OK)
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if contextual, ok := handler.(ContextRequestHandler); ok {
		return contextual.HandleRequestContext(ctx, req)
	}
	return handler.HandleRequest(req)
}

type protocolVersionProvider interface {
	EffectiveProtocolVersion() int
}

func NewDeferredHandler() *DeferredHandler {
	return &DeferredHandler{ready: make(chan struct{})}
}

func (d *DeferredHandler) SetHandler(handler RequestHandler) {
	d.mu.Lock()
	d.handler = handler
	select {
	case <-d.ready:
		// Already closed.
	default:
		close(d.ready)
	}
	d.mu.Unlock()
}

func (d *DeferredHandler) HandleRequest(req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.HandleRequestContext(ctx, req)
}

func (d *DeferredHandler) HandleRequestContext(ctx context.Context, req *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	d.mu.RLock()
	h := d.handler
	d.mu.RUnlock()
	if h != nil {
		return handleRequestContext(ctx, h, req)
	}

	select {
	case <-d.ready:
		d.mu.RLock()
		h = d.handler
		d.mu.RUnlock()
		if h != nil {
			return handleRequestContext(ctx, h, req)
		}
	case <-ctx.Done():
		return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, ctx.Err()
	}

	return &protocol.WinbinddResponse{Result: protocol.WINBINDD_ERROR, StructVersion: 2}, fmt.Errorf("handler not ready")
}

// NewServer creates a new Unix domain socket server.
// The socketPath specifies where the Unix socket will be created.
// The handler processes all incoming winbindd requests.
func NewServer(socketPath string, handler RequestHandler) (*Server, error) {
	return NewServerWithLimits(socketPath, handler, netutil.Limits{})
}

func NewServerWithLimits(socketPath string, handler RequestHandler, limits netutil.Limits) (*Server, error) {
	return &Server{
		socketPath: socketPath,
		handler:    handler,
		work:       netutil.NewWork(limits),
	}, nil
}

// NewServerWithListener creates a server using a pre-bound listener (e.g., systemd socket activation).
func NewServerWithListener(socketPath string, handler RequestHandler, listener net.Listener) (*Server, error) {
	return NewServerWithListenerAndLimits(socketPath, handler, listener, netutil.Limits{})
}

func NewServerWithListenerAndLimits(socketPath string, handler RequestHandler, listener net.Listener, limits netutil.Limits) (*Server, error) {
	return &Server{
		socketPath: socketPath,
		listener:   listener,
		handler:    handler,
		work:       netutil.NewWork(limits),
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

func (s *Server) prepareListener() (net.Listener, error) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if err := s.work.Context.Err(); err != nil {
		return nil, err
	}
	if s.listener != nil {
		if s.debugSetup {
			logging.Infof("[SOCK-SETUP] Using systemd listener for %s", s.socketPath)
		}
		logging.Infof("Unix socket server listening (systemd): %s", s.socketPath)
		return s.listener, nil
	}

	// Create directory with proper ownership (root:root 0755)
	dir := filepath.Dir(s.socketPath)
	if err := s.ensureSocketDir(dir); err != nil {
		return nil, fmt.Errorf("failed to setup socket directory: %v", err)
	}
	if err := s.handleExistingSocket(); err != nil {
		return nil, err
	}

	// Create Unix socket listener
	if s.debugSetup {
		logging.Infof("[SOCK-SETUP] Listen unix %s", s.socketPath)
	}

	// If not root, temporarily grant write access to directory
	needsChownBack := false
	if os.Geteuid() != 0 {
		currentUID := os.Getuid()
		if s.debugSetup {
			logging.Infof("[SOCK-SETUP] sudo chown %d:0 %s (temporary)", currentUID, dir)
		}
		cmd := exec.Command("sudo", "-n", "chown", fmt.Sprintf("%d:0", currentUID), dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			return nil, fmt.Errorf("failed to grant temporary directory access via sudo: %v: %s", err, output)
		}
		needsChownBack = true
	}

	listener, err := net.Listen("unix", s.socketPath)

	// Restore directory ownership if we changed it
	if needsChownBack {
		if s.debugSetup {
			logging.Infof("[SOCK-SETUP] sudo chown 0:0 %s (restore)", dir)
		}
		cmd := exec.Command("sudo", "-n", "chown", "0:0", dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			// Log but don't fail - socket creation is more important
			logging.Infof("Warning: failed to restore directory ownership: %v: %s", err, output)
		}
	}

	if err != nil {
		return nil, fmt.Errorf("failed to create listener: %v", err)
	}
	s.createdSock = true

	// Set socket permissions to 0777
	if s.debugSetup {
		logging.Infof("[SOCK-SETUP] chmod %s (0777)", s.socketPath)
	}
	if err := os.Chmod(s.socketPath, 0777); err != nil {
		listener.Close()
		return nil, fmt.Errorf("failed to set socket permissions: %v", err)
	}

	// Change socket ownership to root:root
	if os.Geteuid() != 0 {
		if s.debugSetup {
			logging.Infof("[SOCK-SETUP] sudo chown 0:0 %s", s.socketPath)
		}
		cmd := exec.Command("sudo", "-n", "chown", "0:0", s.socketPath)
		if output, err := cmd.CombinedOutput(); err != nil {
			listener.Close()
			return nil, fmt.Errorf("failed to set socket ownership via sudo: %v: %s", err, output)
		}
	}

	s.listener = listener
	logging.Infof("Unix socket server listening on: %s", s.socketPath)

	return listener, nil
}

// Stop stops the server by closing the Unix socket listener.
// It returns any error encountered while closing the listener.
func (s *Server) Stop() error {
	s.stopOnce.Do(func() { s.work.Stop(); s.stopErr = s.stopListener() })
	return errors.Join(s.stopErr, s.work.Wait())
}

func (s *Server) stopListener() error {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	var firstErr error
	if s.listener != nil {
		if err := s.listener.Close(); err != nil {
			firstErr = err
		}
	}
	if s.createdSock {
		if err := removeSocketPath(s.socketPath, s.debugSetup); err != nil && !os.IsNotExist(err) {
			logging.Infof("[SOCK-CLEANUP] Failed for %s: %v", s.socketPath, err)
			if firstErr == nil {
				firstErr = err
			}
		} else {
			logging.Infof("[SOCK-CLEANUP] Finished for %s", s.socketPath)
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

func (s *Server) handleExistingSocket() error {
	info, err := os.Stat(s.socketPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to stat socket path: %v", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("socket path exists but is not a socket: %s", s.socketPath)
	}

	inode, err := socketInode(info)
	if err != nil {
		return fmt.Errorf("failed to read socket inode: %v", err)
	}

	holders, err := findSocketHolders(inode)
	if err != nil {
		return fmt.Errorf("failed to check socket holders: %v", err)
	}
	if len(holders) == 0 {
		logging.Infof("[SOCK-CHECK] Stale socket detected at %s", s.socketPath)
		if err := removeSocketPath(s.socketPath, s.debugSetup); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("failed to remove stale socket %s: %v", s.socketPath, err)
		}
		logging.Infof("[SOCK-CHECK] Stale socket removed at %s", s.socketPath)
		return nil
	}

	summary := formatSocketHolders(holders)
	logging.Infof("[SOCK-CHECK] Socket %s held by %s", s.socketPath, summary)
	if err := probeWinbinddNull(s.socketPath); err != nil {
		logging.Infof("[SOCK-CHECK] WINBINDD_NULL probe failed: %v", err)
		return fmt.Errorf("socket already in use by %s", summary)
	}
	logging.Infof("[SOCK-CHECK] WINBINDD_NULL probe succeeded for %s", s.socketPath)
	return fmt.Errorf("socket already in use by %s", summary)
}

func socketInode(info os.FileInfo) (uint64, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("failed to read stat info")
	}
	return stat.Ino, nil
}

func findSocketHolders(inode uint64) ([]socketHolder, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}

	var holders []socketHolder
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		name, cmdline := readProcName(pid)
		if !isWinbindProcess(name, cmdline) {
			continue
		}
		owns, err := processHasSocket(pid, inode)
		if err != nil || !owns {
			continue
		}
		holders = append(holders, socketHolder{pid: pid, name: name, cmdline: cmdline})
	}

	return holders, nil
}

func readProcName(pid int) (string, string) {
	commPath := filepath.Join("/proc", strconv.Itoa(pid), "comm")
	commData, _ := os.ReadFile(commPath)
	name := strings.TrimSpace(string(commData))

	cmdlinePath := filepath.Join("/proc", strconv.Itoa(pid), "cmdline")
	cmdlineData, _ := os.ReadFile(cmdlinePath)
	cmdline := strings.ReplaceAll(string(cmdlineData), "\x00", " ")
	cmdline = strings.TrimSpace(cmdline)

	return name, cmdline
}

func isWinbindProcess(name, cmdline string) bool {
	base := strings.TrimSpace(name)
	if base == "" && cmdline != "" {
		fields := strings.Fields(cmdline)
		if len(fields) > 0 {
			base = filepath.Base(fields[0])
		}
	}
	if base == "adbind" {
		return true
	}
	if winbindNameRe.MatchString(base) {
		return true
	}
	if cmdline != "" {
		fields := strings.Fields(cmdline)
		if len(fields) > 0 {
			cmdBase := filepath.Base(fields[0])
			return cmdBase == "adbind" || winbindNameRe.MatchString(cmdBase)
		}
	}
	return false
}

func processHasSocket(pid int, inode uint64) (bool, error) {
	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		fdPath := filepath.Join(fdDir, entry.Name())
		info, err := os.Stat(fdPath)
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			continue
		}
		if stat.Ino == inode && info.Mode()&os.ModeSocket != 0 {
			return true, nil
		}
	}
	return false, nil
}

func formatSocketHolders(holders []socketHolder) string {
	parts := make([]string, 0, len(holders))
	for _, holder := range holders {
		name := holder.name
		if name == "" {
			name = "pid"
		}
		parts = append(parts, fmt.Sprintf("%s(%d)", name, holder.pid))
	}
	return strings.Join(parts, ", ")
}

func probeWinbinddNull(socketPath string) error {
	conn, err := net.DialTimeout("unix", socketPath, 1*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	req, err := buildNullRequest(uint32(os.Getpid()))
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}

	header := make([]byte, 8)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}
	length := binary.LittleEndian.Uint32(header[:4])
	if length < 8 {
		return fmt.Errorf("invalid response length %d", length)
	}
	remaining := int(length - 8)
	if remaining > 0 {
		buf := make([]byte, remaining)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return err
		}
	}
	return nil
}

func buildNullRequest(pid uint32) ([]byte, error) {
	const requestLen = 24 + (256 * 3) + 8 + 1024
	buf := bytes.NewBuffer(make([]byte, 0, requestLen))
	if err := binary.Write(buf, binary.LittleEndian, uint32(requestLen)); err != nil {
		return nil, err
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(protocol.WINBINDD_NULL)); err != nil {
		return nil, err
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(protocol.WINBINDD_NULL)); err != nil {
		return nil, err
	}
	if err := binary.Write(buf, binary.LittleEndian, pid); err != nil {
		return nil, err
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(0)); err != nil {
		return nil, err
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(0)); err != nil {
		return nil, err
	}
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	buf.Write(make([]byte, 256))
	if err := binary.Write(buf, binary.LittleEndian, uint32(0)); err != nil {
		return nil, err
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(0)); err != nil {
		return nil, err
	}
	buf.Write(make([]byte, 1024))
	return buf.Bytes(), nil
}

func removeSocketPath(path string, debug bool) error {
	if err := os.Remove(path); err != nil {
		if os.IsNotExist(err) {
			return err
		}
		if os.IsPermission(err) || strings.Contains(err.Error(), "permission denied") {
			if debug {
				logging.Infof("[SOCK-CLEANUP] sudo rm -f %s", path)
			}
			cmd := exec.Command("sudo", "-n", "rm", "-f", path)
			output, sudoErr := cmd.CombinedOutput()
			if sudoErr != nil {
				return fmt.Errorf("failed to remove socket via sudo: %v: %s", sudoErr, output)
			}
			if debug && len(output) > 0 {
				logging.Infof("[SOCK-CLEANUP] sudo output: %s", strings.TrimSpace(string(output)))
			}
			if _, statErr := os.Stat(path); statErr == nil {
				return fmt.Errorf("socket still exists after sudo removal")
			} else if !os.IsNotExist(statErr) {
				return fmt.Errorf("socket stat after sudo removal failed: %v", statErr)
			}
			if debug {
				logging.Infof("[SOCK-CLEANUP] sudo removal confirmed for %s", path)
			}
			return nil
		}
		return err
	}
	if _, statErr := os.Stat(path); statErr == nil {
		return fmt.Errorf("socket still exists after removal")
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("socket stat after removal failed: %v", statErr)
	}
	return nil
}

func (s *Server) acceptLoop(listener net.Listener) error {
	// Accept connections
	for {
		conn, err := listener.Accept()
		if err != nil {
			if isListenerClosedErr(err) {
				return nil
			}
			logging.Infof("Accept error: %v", err)
			continue
		}

		if !s.work.Add(conn) {
			conn.Close()
			continue
		}
		go func() { defer s.work.Remove(conn); s.handleConnection(conn) }()
	}
}

func isListenerClosedErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) {
		return true
	}
	return strings.Contains(err.Error(), "use of closed network connection")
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
				logging.Infof("[SOCK-SETUP] mkdir %s (0755, root:root)", dir)
			}
			if err := os.MkdirAll(dir, 0755); err != nil {
				return fmt.Errorf("failed to create directory: %v", err)
			}
			s.createdDir = true
			return nil
		}

		// Not running as root, use sudo to create and set ownership
		if s.debugSetup {
			logging.Infof("[SOCK-SETUP] sudo mkdir -p %s", dir)
		}
		cmd := exec.Command("sudo", "-n", "mkdir", "-p", dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to create directory via sudo (passwordless sudo required): %v: %s", err, output)
		}

		if s.debugSetup {
			logging.Infof("[SOCK-SETUP] sudo chmod 0755 %s", dir)
		}
		cmd = exec.Command("sudo", "-n", "chmod", "0755", dir)
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("failed to set directory permissions via sudo: %v: %s", err, output)
		}

		if s.debugSetup {
			logging.Infof("[SOCK-SETUP] sudo chown 0:0 %s", dir)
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
				logging.Infof("[SOCK-SETUP] Fixing %s ownership/permissions", dir)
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
				logging.Infof("[SOCK-SETUP] sudo chown 0:0 %s", dir)
			}
			cmd := exec.Command("sudo", "-n", "chown", "0:0", dir)
			if output, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("failed to fix directory ownership via sudo (passwordless sudo required): %v: %s", err, output)
			}

			if s.debugSetup {
				logging.Infof("[SOCK-SETUP] sudo chmod 0755 %s", dir)
			}
			cmd = exec.Command("sudo", "-n", "chmod", "0755", dir)
			if output, err := cmd.CombinedOutput(); err != nil {
				return fmt.Errorf("failed to fix directory permissions via sudo: %v: %s", err, output)
			}
		}
	} else if s.debugSetup {
		logging.Infof("[SOCK-SETUP] Parent dir %s already has correct ownership/permissions", dir)
	}

	return nil
}

// handleConnection handles a single client connection
func (s *Server) handleConnection(conn net.Conn) {
	defer conn.Close()
	const connectionBytes = 6 << 20
	if !s.work.Acquire(connectionBytes) {
		return
	}
	defer s.work.Release(connectionBytes)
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
		conn.SetReadDeadline(time.Now().Add(s.work.Limits.IOTimeout))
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
				if _, err := io.ReadFull(reader, extra); err != nil {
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
			if err := recorder.RecordRequest(responseCounter, req, requestOnWire); err != nil {
				logging.Infof("Socket recorder write request failed, disabling recorder: %v", err)
				_ = recorder.Close()
				recorder = nil
			}
		}

		if s.debugReq {
			logging.Infof("[SOCK-REQ] Received command: %d from PID: %d", req.Cmd, req.Pid)
			logging.Infof("[SOCK-REQ] Request: %s", requestSummaryWithProtocol(req, s.effectiveProtocolVersion()))
		}

		// Handle request
		ctx, cancel := context.WithTimeout(s.work.Context, s.work.Limits.RequestTimeout)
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
		if len(resp.ExtraData) > 1<<20 {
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

		conn.SetWriteDeadline(time.Now().Add(s.work.Limits.IOTimeout))
		written := 0
		for written < len(respData) {
			n, err := conn.Write(respData[written:])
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

func newSocketConversationRecorder(dir string, conn net.Conn) (*socketConversationRecorder, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	f, err := logging.NewPrivateRecord(dir, "conversation")
	if err != nil {
		return nil, err
	}
	rec := &socketConversationRecorder{file: f, started: time.Now().UTC()}
	if err := rec.writeHeader(conn); err != nil {
		_ = f.Close()
		return nil, err
	}
	return rec, nil
}

func sanitizeRecorderToken(value string) string {
	if value == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range value {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	clean := strings.Trim(b.String(), "._-")
	if clean == "" {
		clean = "unknown"
	}
	if len(clean) > 64 {
		clean = clean[:64]
	}
	return clean
}

func (r *socketConversationRecorder) writeHeader(conn net.Conn) error {
	if r == nil || r.file == nil {
		return nil
	}
	local := ""
	remote := ""
	if conn != nil {
		if conn.LocalAddr() != nil {
			local = conn.LocalAddr().String()
		}
		if conn.RemoteAddr() != nil {
			remote = conn.RemoteAddr().String()
		}
	}
	_, err := fmt.Fprintf(r.file,
		"socket_conversation_start=%s\nlocal_addr=%q\nremote_addr=%q\n\n",
		r.started.Format(time.RFC3339Nano), local, remote)
	return err
}

func (r *socketConversationRecorder) RecordRequest(seq int, req *protocol.WinbinddRequest, raw []byte) error {
	if r == nil || r.file == nil {
		return nil
	}
	if _, err := fmt.Fprintf(r.file, "=== request #%d ts=%s ===\n", seq, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if req != nil {
		if _, err := fmt.Fprintln(r.file, requestSummary(req)); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintln(r.file, "<nil request>"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(r.file, "raw_len=%d\npayload=omitted\n\n", len(raw)); err != nil {
		return err
	}
	return nil
}

func (r *socketConversationRecorder) RecordResponse(seq int, resp *protocol.WinbinddResponse, raw []byte) error {
	if r == nil || r.file == nil {
		return nil
	}
	if _, err := fmt.Fprintf(r.file, "=== response #%d ts=%s ===\n", seq, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
		return err
	}
	if resp != nil {
		if _, err := fmt.Fprintln(r.file, responseSummary(resp, raw)); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintln(r.file, "<nil response>"); err != nil {
		return err
	}
	if _, err := fmt.Fprintf(r.file, "raw_len=%d\npayload=omitted\n\n", len(raw)); err != nil {
		return err
	}
	return nil
}

func (r *socketConversationRecorder) Close() error {
	if r == nil || r.file == nil {
		return nil
	}
	_, _ = fmt.Fprintf(r.file, "socket_conversation_end=%s\n", time.Now().UTC().Format(time.RFC3339Nano))
	err := r.file.Close()
	r.file = nil
	return err
}

func readXIDsToSIDsSideband(conn net.Conn, reader *bufio.Reader) []byte {
	return readRequestSideband(conn, reader, protocol.WINBINDD_XIDS_TO_SIDS)
}

func readLookupRIDSSideband(conn net.Conn, reader *bufio.Reader) []byte {
	return readRequestSideband(conn, reader, protocol.WINBINDD_CHECK_MACHACC)
}

const compatWinbinddGetSidAliasesCmd uint32 = 46
const compatWinbinddGetSidAliasesCmdV2 uint32 = 47

func readRequestSideband(conn net.Conn, reader *bufio.Reader, cmd uint32) []byte {
	if conn == nil || reader == nil {
		return nil
	}
	if cmd != protocol.WINBINDD_XIDS_TO_SIDS && cmd != protocol.WINBINDD_CHECK_MACHACC && cmd != protocol.WINBINDD_PING && cmd != compatWinbinddGetSidAliasesCmd && cmd != compatWinbinddGetSidAliasesCmdV2 {
		return nil
	}

	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Millisecond)); err != nil {
		return nil
	}
	defer conn.SetReadDeadline(time.Time{})

	first, err := reader.Peek(1)
	if err != nil || len(first) == 0 {
		return nil
	}
	switch cmd {
	case protocol.WINBINDD_XIDS_TO_SIDS:
		if !isXIDPrefix(first[0]) {
			return nil
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		if !isRIDPrefix(first[0]) {
			return nil
		}
	case protocol.WINBINDD_PING:
		if first[0] != 'S' {
			return nil
		}
	case compatWinbinddGetSidAliasesCmd, compatWinbinddGetSidAliasesCmdV2:
		if first[0] != 'S' {
			return nil
		}
	}

	const maxSideband = 4096
	sideband := make([]byte, 0, 64)
	for len(sideband) < maxSideband {
		b, readErr := reader.ReadByte()
		if readErr != nil {
			return nil
		}
		sideband = append(sideband, b)
		if b == 0 {
			break
		}
	}

	if len(sideband) == 0 || sideband[len(sideband)-1] != 0 {
		return nil
	}
	switch cmd {
	case protocol.WINBINDD_XIDS_TO_SIDS:
		if !isValidXIDsToSIDsSideband(sideband) {
			return nil
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		if !isValidLookupRIDSSideband(sideband) {
			return nil
		}
	case protocol.WINBINDD_PING:
		if !isValidSIDToUIDSideband(sideband) {
			return nil
		}
	case compatWinbinddGetSidAliasesCmd, compatWinbinddGetSidAliasesCmdV2:
		if !isValidSIDToUIDSideband(sideband) {
			return nil
		}
	}
	return sideband
}

func isValidSIDToUIDSideband(data []byte) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(trimmed, "S-")
}

func sidToUIDSideband(data []byte) string {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if strings.HasPrefix(trimmed, "S-") {
		return trimmed
	}
	return ""
}

func isXIDPrefix(b byte) bool {
	switch b {
	case 'U', 'u', 'G', 'g', 'B', 'b':
		return true
	default:
		return false
	}
}

func isRIDPrefix(b byte) bool {
	return b >= '0' && b <= '9'
}

func isValidXIDsToSIDsSideband(data []byte) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if trimmed == "" {
		return false
	}

	for _, token := range strings.Split(trimmed, "\n") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if _, ok := parseSocketXIDToken(token); !ok {
			return false
		}
	}
	return true
}

func isValidLookupRIDSSideband(data []byte) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if trimmed == "" {
		return false
	}

	tokens := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == '\n' || r == ',' || r == ' ' || r == '\t' || r == '\r'
	})
	if len(tokens) == 0 {
		return false
	}

	for _, token := range tokens {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if _, err := strconv.ParseUint(token, 10, 32); err != nil {
			return false
		}
	}
	return true
}

func parseSocketXIDToken(token string) (uint32, bool) {
	if len(token) < 2 {
		return 0, false
	}
	if !isXIDPrefix(token[0]) {
		return 0, false
	}
	for i := 1; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(token[1:], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func requestSummary(req *protocol.WinbinddRequest) string {
	return requestSummaryWithProtocol(req, 0)
}

func requestSummaryWithProtocol(req *protocol.WinbinddRequest, protocolVersion int) string {
	b := strings.Builder{}

	b.WriteString("WinbinddRequest {\n")
	b.WriteString(fmt.Sprintf("  %-11s %d (0x%08x)\n", "Length:", req.Length, req.Length))
	b.WriteString(fmt.Sprintf("  %-11s %d (%s)\n", "Cmd:", req.Cmd, cmdNameForRequestWithProtocol(req, protocolVersion)))
	b.WriteString(fmt.Sprintf("  %-11s %d\n", "OrigCmd:", req.OrigCmd))
	b.WriteString(fmt.Sprintf("  %-11s %d\n", "Pid:", req.Pid))
	b.WriteString(fmt.Sprintf("  %-11s 0x%08x (%s)\n", "Flags:", req.Flags, formatFlags(req.Flags)))
	b.WriteString(fmt.Sprintf("  %-11s %d\n", "ExtraLen:", req.ExtraLen))

	b.WriteString("  Payload:    omitted\n")
	b.WriteString("}")

	return b.String()
}

func responseSummary(resp *protocol.WinbinddResponse, respData []byte) string {
	b := strings.Builder{}

	b.WriteString("WinbinddResponse {\n")
	b.WriteString(fmt.Sprintf("  %-11s %d (0x%08x)\n", "Length:", resp.Length, resp.Length))
	b.WriteString(fmt.Sprintf("  %-11s %d (%s)\n", "Result:", resp.Result, resultName(resp.Result)))
	b.WriteString(fmt.Sprintf("  %-11s %d\n", "ExtraLen:", resp.ExtraLen))

	b.WriteString(fmt.Sprintf("  RawLength:  %d\n  Payload:    omitted\n", len(respData)))
	b.WriteString("}")

	return b.String()
}

func dumpBytes(data []byte) string {
	// For passwd responses (1288+ bytes), show more detail
	if len(data) > 1000 {
		return fmt.Sprintf("%s...(%d bytes)\n         First 1300 bytes:\n%s",
			hex.EncodeToString(data[:64]), len(data),
			hexDumpFormatted(data[:min(1300, len(data))]))
	}
	const maxLen = 64
	if len(data) <= maxLen {
		return hex.EncodeToString(data)
	}
	return fmt.Sprintf("%s...(%d bytes)", hex.EncodeToString(data[:maxLen]), len(data))
}

func hexDumpFormatted(data []byte) string {
	var b strings.Builder
	for i := 0; i < len(data); i += 16 {
		b.WriteString(fmt.Sprintf("         %04x: ", i))
		end := min(i+16, len(data))
		for j := i; j < end; j++ {
			b.WriteString(fmt.Sprintf("%02x ", data[j]))
		}
		// Padding
		for j := end; j < i+16; j++ {
			b.WriteString("   ")
		}
		b.WriteString(" |")
		for j := i; j < end; j++ {
			if data[j] >= 32 && data[j] < 127 {
				b.WriteByte(data[j])
			} else {
				b.WriteByte('.')
			}
		}
		b.WriteString("|\n")
	}
	return b.String()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func cmdName(cmd uint32) string {
	switch cmd {
	case protocol.WINBINDD_NULL:
		return "WINBINDD_NULL"
	case protocol.WINBINDD_GETPWNAM:
		return "WINBINDD_GETPWNAM"
	case protocol.WINBINDD_GETPWUID:
		return "WINBINDD_GETPWUID"
	case protocol.WINBINDD_GETGRNAM:
		return "WINBINDD_GETGRNAM"
	case protocol.WINBINDD_GETGRGID:
		return "WINBINDD_GETGRGID"
	case protocol.WINBINDD_PAM_AUTH:
		return "WINBINDD_PAM_AUTH"
	case protocol.WINBINDD_GETGROUPS:
		return "WINBINDD_GETGROUPS"
	case protocol.WINBINDD_SETGRENT:
		return "WINBINDD_SETGRENT"
	case protocol.WINBINDD_GETUSERSIDS:
		return "WINBINDD_GETUSERSIDS"
	case protocol.WINBINDD_LOOKUPSID:
		return "WINBINDD_LOOKUPSID"
	case 21:
		return "WINBINDD_LOOKUPSID"
	case protocol.WINBINDD_LOOKUPNAME:
		return "WINBINDD_LOOKUPNAME"
	case 22:
		return "WINBINDD_LOOKUPNAME"
	case protocol.WINBINDD_SID_TO_UID:
		return "WINBINDD_SID_TO_UID"
	case protocol.WINBINDD_SID_TO_GID:
		return "WINBINDD_SID_TO_GID"
	case protocol.WINBINDD_UID_TO_SID:
		return "WINBINDD_UID_TO_SID"
	case protocol.WINBINDD_GID_TO_SID:
		return "WINBINDD_GID_TO_SID"
	case protocol.WINBINDD_ALLOCATE_UID:
		return "WINBINDD_ALLOCATE_UID"
	case protocol.WINBINDD_LIST_USERS:
		return "WINBINDD_LIST_USERS"
	case protocol.WINBINDD_LIST_GROUPS:
		return "WINBINDD_LIST_GROUPS"
	case protocol.WINBINDD_CHECK_MACHACC:
		return "WINBINDD_LOOKUPRIDS"
	case protocol.WINBINDD_PING:
		return "WINBINDD_PING"
	case protocol.WINBINDD_XIDS_TO_SIDS:
		return "WINBINDD_XIDS_TO_SIDS"
	case protocol.WINBINDD_INFO:
		return "WINBINDD_INFO"
	case protocol.WINBINDD_INTERFACE_VERSION_OP:
		return "WINBINDD_INTERFACE_VERSION_OP"
	case protocol.WINBINDD_DOMAIN_NAME:
		return "WINBINDD_DOMAIN_NAME"
	case protocol.WINBINDD_DOMAIN_INFO:
		return "WINBINDD_DOMAIN_INFO"
	case protocol.WINBINDD_DSGETDCNAME:
		return "WINBINDD_DSGETDCNAME"
	case protocol.WINBINDD_GETDCNAME:
		return "WINBINDD_GETDCNAME"
	case protocol.WINBINDD_NETBIOS_NAME:
		return "WINBINDD_NETBIOS_NAME"
	case protocol.WINBINDD_GETGRENT:
		return "WINBINDD_GETGRENT"
	case protocol.WINBINDD_INTERFACE_VERSION_QUERY:
		return "WINBINDD_INTERFACE_VERSION_QUERY"
	case protocol.WINBINDD_GETPWENT:
		return "WINBINDD_GETPWENT"
	case protocol.WINBINDD_LIST_TRUSTDOM:
		return "WINBINDD_LIST_TRUSTDOM"
	case protocol.WINBINDD_GETPWSID:
		return "WINBINDD_GETPWSID"
	default:
		return fmt.Sprintf("UNKNOWN_%d", cmd)
	}
}

func cmdNameForRequest(req *protocol.WinbinddRequest) string {
	return cmdNameForRequestWithProtocol(req, 0)
}

func cmdNameForRequestWithProtocol(req *protocol.WinbinddRequest, protocolVersion int) string {
	if req != nil && protocolVersion == 31 {
		if req.Cmd == protocol.WINBINDD_PING {
			if sidToUIDSideband(req.ExtraData) != "" {
				return "WINBINDD_SID_TO_UID"
			}
		}
		return protocol.Proto31CommandName(req.Cmd)
	}

	if req != nil && req.Cmd == protocol.WINBINDD_LOOKUPNAME && protocolVersion == 31 {
		return "WINBINDD_PAM_AUTH"
	}
	if req != nil && req.Cmd == protocol.WINBINDD_PING {
		if sidToUIDSideband(req.ExtraData) != "" {
			return "WINBINDD_SID_TO_UID"
		}
	}
	if req != nil && req.Cmd == protocol.WINBINDD_ALLOCATE_UID {
		user := strings.TrimSpace(protocol.ExtractString(req.Agent[:]))
		if user == "" || user == "wbinfo" {
			return "WINBINDD_NETBIOS_NAME"
		}
	}
	if req == nil {
		return "UNKNOWN"
	}
	return cmdName(req.Cmd)
}

func (s *Server) effectiveProtocolVersion() int {
	if s == nil || s.handler == nil {
		return 0
	}
	if provider, ok := s.handler.(protocolVersionProvider); ok {
		return provider.EffectiveProtocolVersion()
	}
	return 0
}

func resultName(result uint32) string {
	switch result {
	case protocol.WINBINDD_ERROR:
		return "WINBINDD_ERROR"
	case protocol.WINBINDD_PENDING:
		return "WINBINDD_PENDING"
	case protocol.WINBINDD_OK:
		return "WINBINDD_OK"
	case 32:
		return "PROTOCOL_VERSION_32"
	case 33:
		return "PROTOCOL_VERSION_33"
	default:
		return fmt.Sprintf("UNKNOWN_%d", result)
	}
}

func formatFlags(flags uint32) string {
	if flags == 0 {
		return "none"
	}

	var parts []string
	flagMap := map[uint32]string{
		protocol.WBFLAG_PAM_INFO3_NDR:        "PAM_INFO3_NDR",
		protocol.WBFLAG_PAM_INFO3_TEXT:       "PAM_INFO3_TEXT",
		protocol.WBFLAG_PAM_USER_SESSION_KEY: "PAM_USER_SESSION_KEY",
		protocol.WBFLAG_PAM_LMKEY:            "PAM_LMKEY",
		protocol.WBFLAG_PAM_CONTACT_TRUSTDOM: "PAM_CONTACT_TRUSTDOM",
		protocol.WBFLAG_QUERY_ONLY:           "QUERY_ONLY",
		protocol.WBFLAG_PAM_UNIX_NAME:        "PAM_UNIX_NAME",
		protocol.WBFLAG_BIG_NTLMSSP_CHALL:    "BIG_NTLMSSP_CHALL",
		protocol.WBFLAG_PAM_AUTH_PAC:         "PAM_AUTH_PAC",
		protocol.WBFLAG_FROM_NSS:             "FROM_NSS",
	}

	for flag, name := range flagMap {
		if flags&flag != 0 {
			parts = append(parts, name)
		}
	}

	if len(parts) == 0 {
		return fmt.Sprintf("0x%08x", flags)
	}

	return strings.Join(parts, " | ")
}
