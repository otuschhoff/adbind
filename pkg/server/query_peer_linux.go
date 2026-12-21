//go:build linux

package server

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

func queryPeer(conn net.Conn) (QueryPeer, error) {
	unix, ok := conn.(*net.UnixConn)
	if !ok {
		return QueryPeer{}, errors.New("query endpoint requires a Unix connection")
	}
	raw, err := unix.SyscallConn()
	if err != nil {
		return QueryPeer{}, fmt.Errorf("access query peer socket descriptor: %w", err)
	}
	var cred *syscall.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		cred, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return QueryPeer{}, fmt.Errorf("inspect query peer socket descriptor: %w", err)
	}
	if peerErr != nil {
		return QueryPeer{}, fmt.Errorf("read kernel query peer credentials: %w", peerErr)
	}
	if cred == nil || cred.Pid <= 0 {
		return QueryPeer{}, errors.New("kernel peer credentials unavailable")
	}
	return QueryPeer{PID: cred.Pid, UID: cred.Uid, GID: cred.Gid}, nil
}

func validateQuerySocketOwner(info os.FileInfo, uid, gid *int) error {
	if info == nil {
		return errors.New("query socket metadata unavailable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 && int64(stat.Uid) != int64(os.Geteuid()) && (uid == nil || int64(stat.Uid) != int64(*uid)) {
		return errors.New("query socket is not owned by root, this process or the explicit socket owner")
	}
	if uid != nil && int64(stat.Uid) != int64(*uid) || gid != nil && int64(stat.Gid) != int64(*gid) {
		return errors.New("query socket ownership does not match endpoint policy")
	}
	return nil
}

func validateActivatedStream(fd int) error {
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil {
		return fmt.Errorf("read activated query socket type: %w", err)
	}
	listening, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	if err != nil {
		return fmt.Errorf("read activated query socket listen state: %w", err)
	}
	if kind != syscall.SOCK_STREAM || listening != 1 {
		return errors.New("activation requires a listening stream socket")
	}
	return nil
}

// Bind before listen so permissions are final before any client can connect.
func bindQuerySocket(endpoint QueryEndpoint) (_ net.Listener, _ os.FileInfo, err error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("create query socket: %w", err)
	}
	file := os.NewFile(uintptr(fd), "query-listener")
	defer func() {
		err = errors.Join(err, file.Close())
	}()
	if bindErr := syscall.Bind(fd, &syscall.SockaddrUnix{Name: endpoint.Path}); bindErr != nil {
		return nil, nil, fmt.Errorf("bind query socket: %w", bindErr)
	}
	owned, err := os.Lstat(endpoint.Path)
	if err != nil {
		return nil, nil, fmt.Errorf("stat bound query socket: %w", err)
	}
	uid, gid := -1, -1
	if endpoint.UID != nil {
		uid = *endpoint.UID
	}
	if endpoint.GID != nil {
		gid = *endpoint.GID
	}
	if uid != -1 || gid != -1 {
		if chownErr := os.Chown(endpoint.Path, uid, gid); chownErr != nil {
			return nil, owned, fmt.Errorf("set bound query socket owner: %w", chownErr)
		}
	}
	if chmodErr := os.Chmod(endpoint.Path, endpoint.Mode); chmodErr != nil {
		return nil, owned, fmt.Errorf("set bound query socket mode: %w", chmodErr)
	}
	if validateQuerySocketErr := validateQuerySocket(endpoint); validateQuerySocketErr != nil {
		return nil, owned, validateQuerySocketErr
	}
	if listenErr := syscall.Listen(fd, endpoint.Limits.MaxConnections); listenErr != nil {
		return nil, owned, fmt.Errorf("listen on bound query socket: %w", listenErr)
	}
	listener, err := net.FileListener(file)
	if err != nil {
		return nil, owned, fmt.Errorf("adopt bound query socket descriptor: %w", err)
	}
	if unix, ok := listener.(*net.UnixListener); ok {
		unix.SetUnlinkOnClose(false)
	}
	return listener, owned, nil
}
