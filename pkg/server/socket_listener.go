//go:build !windows

package server

import (
	"bytes"
	"encoding/binary"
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
	"syscall"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

var winbindNameRe = regexp.MustCompile(`(?i)^winbind.*`)

const (
	socketProbeDialTimeout = time.Second
	socketProbeIOTimeout   = 2 * time.Second
)

type socketHolder struct {
	pid     int
	name    string
	cmdline string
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
	conn, err := net.DialTimeout("unix", socketPath, socketProbeDialTimeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(socketProbeIOTimeout))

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
	const initialRetryDelay = 5 * time.Millisecond
	const maximumRetryDelay = time.Second
	var retryDelay time.Duration
	for {
		conn, err := listener.Accept()
		if err != nil {
			if isListenerClosedErr(err) {
				return nil
			}
			var temporary net.Error
			if !errors.As(err, &temporary) || !temporary.Temporary() {
				return fmt.Errorf("accept winbind connection: %w", err)
			}
			if retryDelay == 0 {
				retryDelay = initialRetryDelay
			} else {
				retryDelay *= 2
				if retryDelay > maximumRetryDelay {
					retryDelay = maximumRetryDelay
				}
			}
			logging.Infof("Temporary accept error; retrying in %s: %v", retryDelay, err)
			timer := time.NewTimer(retryDelay)
			select {
			case <-s.work.Context.Done():
				timer.Stop()
				return nil
			case <-timer.C:
			}
			continue
		}
		retryDelay = 0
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
