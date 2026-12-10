//go:build !windows

package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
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

func (s *Server) prepareListener() (_ net.Listener, err error) {
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	if cancelErr := s.work.Context.Err(); cancelErr != nil {
		return nil, fmt.Errorf("prepare socket listener: %w", cancelErr)
	}
	if s.listener != nil {
		s.logSystemdListener()
		return s.listener, nil
	}

	ctx, cancel := context.WithTimeout(s.work.Context, s.work.Limits.RequestTimeout)
	defer cancel()
	restoreAttempted := false
	defer func() {
		if err != nil {
			err = s.rollbackListener(err, restoreAttempted)
		}
	}()

	dir := filepath.Dir(s.socketPath)
	if pathErr := s.prepareSocketPath(ctx, dir); pathErr != nil {
		return nil, pathErr
	}

	// Create Unix socket listener
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] Listen unix %s", s.socketPath)
	}

	if accessErr := s.grantSocketDirectoryAccess(ctx, dir); accessErr != nil {
		return nil, accessErr
	}

	listener, err := s.bindSocketListener(ctx, &restoreAttempted)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("check socket setup before changing permissions: %w", err)
	}
	if err := s.setSocketPermissions(ctx); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("finish socket setup: %w", err)
	}
	s.logger.Infof("Unix socket server listening on: %s", s.socketPath)

	return listener, nil
}

func (s *Server) bindSocketListener(ctx context.Context, restoreAttempted *bool) (net.Listener, error) {
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, fmt.Errorf("check socket setup before listening: %w", cancelErr)
	}
	listener, err := s.ops.listen("unix", s.socketPath)
	if listener != nil {
		s.listener = listener
		s.createdSock = true
	}
	if s.restoreDir != "" {
		*restoreAttempted = true
		restoreCtx, restoreCancel := context.WithTimeout(context.Background(), s.work.Limits.ShutdownTimeout)
		err = errors.Join(err, s.restoreSocketDirectory(restoreCtx))
		restoreCancel()
	}
	if err != nil {
		return nil, fmt.Errorf("failed to create listener: %w", err)
	}
	return listener, nil
}

func (s *Server) prepareSocketPath(ctx context.Context, dir string) error {
	if err := s.ensureSocketDir(ctx, dir); err != nil {
		return fmt.Errorf("failed to setup socket directory: %w", err)
	}
	if err := s.handleExistingSocket(ctx); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("check socket setup before granting directory access: %w", err)
	}
	return nil
}

func (s *Server) logSystemdListener() {
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] Using systemd listener for %s", s.socketPath)
	}
	s.logger.Infof("Unix socket server listening (systemd): %s", s.socketPath)
}

func (s *Server) rollbackListener(err error, restoreAttempted bool) error {
	s.work.Stop()
	ctx, cancel := context.WithTimeout(context.Background(), s.work.Limits.ShutdownTimeout)
	defer cancel()
	if !restoreAttempted {
		err = errors.Join(err, s.restoreSocketDirectory(ctx))
	}
	return errors.Join(err, s.stopListenerLocked(ctx))
}

func (s *Server) grantSocketDirectoryAccess(ctx context.Context, dir string) error {
	if s.ops.euid() == 0 {
		return nil
	}
	currentUID := s.ops.uid()
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] sudo chown %d:0 %s (temporary)", currentUID, dir)
	}
	// A failed command may have changed ownership before reporting failure.
	s.restoreDir = dir
	if err := s.socketCommand(ctx, "chown", fmt.Sprintf("%d:0", currentUID), dir); err != nil {
		return fmt.Errorf("failed to grant temporary directory access: %w", err)
	}
	return nil
}

func (s *Server) setSocketPermissions(ctx context.Context) error {
	// Set socket permissions to 0777
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] chmod %s (0777)", s.socketPath)
	}
	if err := s.ops.chmod(s.socketPath, 0o777); err != nil {
		return fmt.Errorf("failed to set socket permissions: %w", err)
	}

	// Change socket ownership to root:root
	if s.ops.euid() != 0 {
		if s.debugSetup {
			s.logger.Infof("[SOCK-SETUP] sudo chown 0:0 %s", s.socketPath)
		}
		if err := s.socketCommand(ctx, "chown", "0:0", s.socketPath); err != nil {
			return fmt.Errorf("failed to set socket ownership: %w", err)
		}
	}
	return nil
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
	ctx, cancel := context.WithTimeout(context.Background(), s.work.Limits.ShutdownTimeout)
	defer cancel()
	return errors.Join(s.restoreSocketDirectory(ctx), s.stopListenerLocked(ctx))
}

func (s *Server) stopListenerLocked(ctx context.Context) error {
	var cleanupErr error
	if s.listener != nil {
		if err := s.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			cleanupErr = errors.Join(cleanupErr, fmt.Errorf("close socket listener: %w", err))
		} else {
			s.listener = nil
		}
	}
	if s.createdSock {
		if err := s.removeSocketPath(ctx, s.socketPath, false); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.logger.Infof("[SOCK-CLEANUP] Failed for %s: %v", s.socketPath, err)
			cleanupErr = errors.Join(cleanupErr, err)
		} else {
			s.createdSock = false
			s.logger.Infof("[SOCK-CLEANUP] Finished for %s", s.socketPath)
		}
	}
	if err := s.removeCreatedSocketDirectory(ctx); err != nil {
		cleanupErr = errors.Join(cleanupErr, err)
	}
	return cleanupErr
}

func (s *Server) removeCreatedSocketDirectory(ctx context.Context) error {
	if !s.createdDir {
		return nil
	}
	dir := filepath.Dir(s.socketPath)
	if err := s.removeSocketPath(ctx, dir, true); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove socket directory: %w", err)
	}
	s.createdDir = false
	if s.restoreDir == dir {
		s.restoreDir = ""
	}
	return nil
}

func (s *Server) handleExistingSocket(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("check existing socket: %w", err)
	}
	info, err := s.ops.stat(s.socketPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to stat socket path: %w", err)
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("socket path exists but is not a socket: %s", s.socketPath)
	}

	inode, err := socketInode(info)
	if err != nil {
		return fmt.Errorf("failed to read socket inode: %w", err)
	}

	holders, err := findSocketHolders(ctx, inode)
	if err != nil {
		return fmt.Errorf("failed to check socket holders: %w", err)
	}
	if len(holders) == 0 {
		s.logger.Infof("[SOCK-CHECK] Stale socket detected at %s", s.socketPath)
		if err := s.removeSocketPath(ctx, s.socketPath, false); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("failed to remove stale socket %s: %w", s.socketPath, err)
		}
		s.logger.Infof("[SOCK-CHECK] Stale socket removed at %s", s.socketPath)
		return nil
	}

	summary := formatSocketHolders(holders)
	s.logger.Infof("[SOCK-CHECK] Socket %s held by %s", s.socketPath, summary)
	if err := probeWinbinddNull(ctx, s.logger, s.socketPath); err != nil {
		s.logger.Infof("[SOCK-CHECK] WINBINDD_NULL probe failed: %v", err)
		return fmt.Errorf("socket already in use by %s: %w", summary, err)
	}
	s.logger.Infof("[SOCK-CHECK] WINBINDD_NULL probe succeeded for %s", s.socketPath)
	return fmt.Errorf("socket already in use by %s", summary)
}

func socketInode(info os.FileInfo) (uint64, error) {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("failed to read stat info")
	}
	return stat.Ino, nil
}

func findSocketHolders(ctx context.Context, inode uint64) ([]socketHolder, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("find socket holders: %w", err)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("list processes for socket holder lookup: %w", err)
	}

	var holders []socketHolder
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("scan processes for socket holders: %w", err)
		}
		holder, owns, err := matchSocketHolder(ctx, entry, inode)
		if err != nil {
			return nil, err
		}
		if owns {
			holders = append(holders, holder)
		}
	}

	if err := ctx.Err(); err != nil {
		return holders, fmt.Errorf("finish socket holder lookup: %w", err)
	}
	return holders, nil
}

func matchSocketHolder(ctx context.Context, entry os.DirEntry, inode uint64) (socketHolder, bool, error) {
	if !entry.IsDir() {
		return socketHolder{}, false, nil
	}
	pid, numeric := processDirectoryPID(entry.Name())
	if !numeric {
		return socketHolder{}, false, nil
	}
	name, cmdline := readProcName(pid)
	if !isWinbindProcess(name, cmdline) {
		return socketHolder{}, false, nil
	}
	owns, err := processHasSocket(ctx, pid, inode)
	if cancelErr := ctx.Err(); cancelErr != nil {
		return socketHolder{}, false, fmt.Errorf("check process socket ownership: %w", cancelErr)
	}
	return socketHolder{pid: pid, name: name, cmdline: cmdline}, err == nil && owns, nil
}

func processDirectoryPID(name string) (int, bool) {
	pid, err := strconv.Atoi(name)
	return pid, err == nil
}

func readProcName(pid int) (string, string) {
	proc, err := os.OpenRoot("/proc")
	if err != nil {
		return "", ""
	}
	defer func() { _ = proc.Close() }()

	dir := strconv.Itoa(pid)
	commData, _ := proc.ReadFile(filepath.Join(dir, "comm"))
	name := strings.TrimSpace(string(commData))

	cmdlineData, _ := proc.ReadFile(filepath.Join(dir, "cmdline"))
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

func processHasSocket(ctx context.Context, pid int, inode uint64) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("check process socket ownership: %w", err)
	}
	fdDir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(fdDir)
	if err != nil {
		return false, fmt.Errorf("list process file descriptors: %w", err)
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return false, fmt.Errorf("scan process file descriptors: %w", err)
		}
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

func probeWinbinddNull(ctx context.Context, appLogger *logging.Logger, socketPath string) error {
	err := exchangeWinbinddNull(ctx, appLogger, socketPath)
	return errors.Join(err, ctx.Err())
}

func exchangeWinbinddNull(ctx context.Context, appLogger *logging.Logger, socketPath string) error {
	dialer := net.Dialer{Timeout: socketProbeDialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", socketPath)
	if err != nil {
		return fmt.Errorf("dial winbind probe socket: %w", err)
	}
	defer closeSocketConnection(appLogger, conn)
	stop := context.AfterFunc(ctx, func() { closeSocketConnection(appLogger, conn) })
	defer stop()
	if setDeadlineErr := conn.SetDeadline(time.Now().Add(socketProbeIOTimeout)); setDeadlineErr != nil {
		return fmt.Errorf("set winbind probe deadline: %w", setDeadlineErr)
	}

	pid := os.Getpid()
	if pid <= 0 || uint64(pid) > uint64(^uint32(0)) {
		return fmt.Errorf("winbind probe process id %d is out of range", pid)
	}
	req, err := buildNullRequest(uint32(pid))
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("write winbind probe request: %w", err)
	}

	const probeHeaderBytes = 8
	header := make([]byte, probeHeaderBytes)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("read winbind probe response header: %w", err)
	}
	length := binary.LittleEndian.Uint32(header[:4])
	if length < probeHeaderBytes {
		return fmt.Errorf("invalid response length %d", length)
	}
	if remaining := int64(length - probeHeaderBytes); remaining > 0 {
		if _, err := io.CopyN(io.Discard, conn, remaining); err != nil {
			return fmt.Errorf("drain winbind probe response body: %w", err)
		}
	}
	return nil
}

func buildNullRequest(pid uint32) ([]byte, error) {
	const (
		probeReqHeaderBytes  = 24
		probeFixedStrCount   = 3
		probeFixedStrBytes   = protocol.WinbindFixedStringLen
		probeReqTrailerBytes = 8
		probeReqDataBytes    = 1024
		requestLen           = probeReqHeaderBytes + (probeFixedStrBytes * probeFixedStrCount) + probeReqTrailerBytes + probeReqDataBytes
	)
	buf := bytes.NewBuffer(make([]byte, 0, requestLen))
	if err := binary.Write(buf, binary.LittleEndian, uint32(requestLen)); err != nil {
		return nil, fmt.Errorf("encode winbind probe request length: %w", err)
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(protocol.WinbindCmdNull)); err != nil {
		return nil, fmt.Errorf("encode winbind probe request command: %w", err)
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(protocol.WinbindCmdNull)); err != nil {
		return nil, fmt.Errorf("encode winbind probe original command: %w", err)
	}
	if err := binary.Write(buf, binary.LittleEndian, pid); err != nil {
		return nil, fmt.Errorf("encode winbind probe process id: %w", err)
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(0)); err != nil {
		return nil, fmt.Errorf("encode winbind probe request flags: %w", err)
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(0)); err != nil {
		return nil, fmt.Errorf("encode winbind probe winbind flags: %w", err)
	}
	buf.Write(make([]byte, probeFixedStrBytes))
	buf.Write(make([]byte, probeFixedStrBytes))
	buf.Write(make([]byte, probeFixedStrBytes))
	if err := binary.Write(buf, binary.LittleEndian, uint32(0)); err != nil {
		return nil, fmt.Errorf("encode winbind probe extra data field: %w", err)
	}
	if err := binary.Write(buf, binary.LittleEndian, uint32(0)); err != nil {
		return nil, fmt.Errorf("encode winbind probe extra data length: %w", err)
	}
	buf.Write(make([]byte, probeReqDataBytes))
	return buf.Bytes(), nil
}

func (s *Server) removeSocketPath(ctx context.Context, path string, directory bool) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("check context before removing socket path: %w", err)
	}
	err := s.ops.remove(path)
	if err == nil {
		if _, statErr := s.ops.stat(path); statErr == nil {
			return errors.New("socket still exists after removal")
		} else if !os.IsNotExist(statErr) {
			return fmt.Errorf("socket stat after removal failed: %w", statErr)
		}
		return nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	if !os.IsPermission(err) && !strings.Contains(err.Error(), "permission denied") {
		return err
	}
	return s.removeSocketPathWithSudo(ctx, path, directory, err)
}

func (s *Server) removeSocketPathWithSudo(ctx context.Context, path string, directory bool, removeErr error) error {
	args := []string{"rm", "-f", path}
	if directory {
		args = []string{"rmdir", path}
	}
	if s.debugSetup {
		s.logger.Infof("[SOCK-CLEANUP] sudo %v", args)
	}
	if err := s.socketCommand(ctx, args[0], args[1:]...); err != nil {
		return errors.Join(removeErr, fmt.Errorf("failed to remove socket via sudo: %w", err))
	}
	if _, statErr := s.ops.stat(path); statErr == nil {
		return errors.New("socket still exists after sudo removal")
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("socket stat after sudo removal failed: %w", statErr)
	}
	if s.debugSetup {
		s.logger.Infof("[SOCK-CLEANUP] sudo removal confirmed for %s", path)
	}
	return nil
}

func (s *Server) acceptLoop(listener net.Listener) error {
	for {
		conn, err := acceptWithRetry(s.work.Context, s.logger, listener)
		if err != nil {
			if isListenerClosedErr(err) || errors.Is(err, s.work.Context.Err()) {
				return nil
			}
			return fmt.Errorf("accept winbind connection: %w", err)
		}
		if !s.work.Add(conn) {
			closeSocketConnection(s.logger, conn)
			continue
		}
		go func() { defer s.work.Remove(conn); s.handleConnection(conn) }()
	}
}

func acceptWithRetry(ctx context.Context, appLogger *logging.Logger, listener net.Listener) (net.Conn, error) {
	const initialRetryDelay = 5 * time.Millisecond
	const maximumRetryDelay = time.Second
	var retryDelay time.Duration
	for {
		conn, err := listener.Accept()
		if err == nil {
			return conn, nil
		}
		if isListenerClosedErr(err) {
			return nil, fmt.Errorf("accept from closed listener: %w", err)
		}
		var temporary net.Error
		//lint:ignore SA1019 Preserve legacy temporary Accept errors and bounded retry compatibility.
		if !errors.As(err, &temporary) || !temporary.Temporary() { //nolint:staticcheck // SA1019: retain bounded legacy temporary-Accept retry compatibility.
			return nil, fmt.Errorf("accept connection without retry: %w", err)
		}
		if retryDelay == 0 {
			retryDelay = initialRetryDelay
		} else {
			retryDelay = min(2*retryDelay, maximumRetryDelay)
		}
		appLogger.Infof("Temporary accept error; retrying in %s: %v", retryDelay, err)
		timer := time.NewTimer(retryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, fmt.Errorf("wait to retry listener accept: %w", ctx.Err())
		case <-timer.C:
		}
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
func (s *Server) ensureSocketDir(ctx context.Context, dir string) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("prepare socket directory: %w", err)
	}
	// Check if directory exists
	stat, err := s.ops.stat(dir)
	if os.IsNotExist(err) {
		return s.createSocketDir(ctx, dir)
	}

	if err != nil {
		return fmt.Errorf("failed to stat directory: %w", err)
	}

	// Directory exists, check ownership and permissions
	if !stat.IsDir() {
		return fmt.Errorf("%s exists but is not a directory", dir)
	}

	sysStat, ok := stat.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("failed to get directory ownership info")
	}

	// Check if directory is owned by root:root with 0755 permissions
	expectedPerm := os.FileMode(0o755)
	if sysStat.Uid != 0 || sysStat.Gid != 0 || stat.Mode().Perm() != expectedPerm {
		return s.fixSocketDir(ctx, dir)
	}
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] Parent dir %s already has correct ownership/permissions", dir)
	}
	return nil
}

func (s *Server) createSocketDir(ctx context.Context, dir string) error {
	// Track partial creation even if an operation reports failure.
	s.createdDir = true
	if s.ops.euid() == 0 {
		if s.debugSetup {
			s.logger.Infof("[SOCK-SETUP] mkdir %s (0755, root:root)", dir)
		}
		if err := s.ops.mkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("failed to create directory: %w", err)
		}
		return nil
	}
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] sudo mkdir -p %s", dir)
	}
	if err := s.socketCommand(ctx, "mkdir", "-p", dir); err != nil {
		return fmt.Errorf("failed to create directory via sudo (passwordless sudo required): %w", err)
	}
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] sudo chmod 0755 %s", dir)
	}
	if err := s.socketCommand(ctx, "chmod", "0755", dir); err != nil {
		return fmt.Errorf("failed to set directory permissions via sudo: %w", err)
	}
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] sudo chown 0:0 %s", dir)
	}
	if err := s.socketCommand(ctx, "chown", "0:0", dir); err != nil {
		return fmt.Errorf("failed to set directory ownership via sudo: %w", err)
	}
	return nil
}

func (s *Server) fixSocketDir(ctx context.Context, dir string) error {
	if s.ops.euid() == 0 {
		return s.fixSocketDirAsRoot(ctx, dir)
	}
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] sudo chown 0:0 %s", dir)
	}
	if err := s.socketCommand(ctx, "chown", "0:0", dir); err != nil {
		return fmt.Errorf("failed to fix directory ownership via sudo (passwordless sudo required): %w", err)
	}
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] sudo chmod 0755 %s", dir)
	}
	if err := s.socketCommand(ctx, "chmod", "0755", dir); err != nil {
		return fmt.Errorf("failed to fix directory permissions via sudo: %w", err)
	}
	return nil
}

func (s *Server) fixSocketDirAsRoot(ctx context.Context, dir string) error {
	if s.debugSetup {
		s.logger.Infof("[SOCK-SETUP] Fixing %s ownership/permissions", dir)
	}
	if err := s.ops.chown(dir, 0, 0); err != nil {
		return fmt.Errorf("failed to chown directory: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("check socket directory setup before chmod: %w", err)
	}
	if err := s.ops.chmod(dir, 0o755); err != nil {
		return fmt.Errorf("failed to chmod directory: %w", err)
	}
	return nil
}
