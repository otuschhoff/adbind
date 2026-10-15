//go:build linux

package server

import (
	"errors"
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
		return QueryPeer{}, err
	}
	var cred *syscall.Ucred
	var peerErr error
	if err := raw.Control(func(fd uintptr) {
		cred, peerErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return QueryPeer{}, err
	}
	if peerErr != nil {
		return QueryPeer{}, peerErr
	}
	if cred == nil || cred.Pid <= 0 {
		return QueryPeer{}, errors.New("kernel peer credentials unavailable")
	}
	return QueryPeer{PID: cred.Pid, UID: cred.Uid, GID: cred.Gid}, nil
}

func validateQuerySocketOwner(info os.FileInfo, uid, gid *int) error {
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 && stat.Uid != uint32(os.Geteuid()) && (uid == nil || stat.Uid != uint32(*uid)) {
		return errors.New("query socket is not owned by root, this process or the explicit socket owner")
	}
	if uid != nil && stat.Uid != uint32(*uid) || gid != nil && stat.Gid != uint32(*gid) {
		return errors.New("query socket ownership does not match endpoint policy")
	}
	return nil
}

func validateActivatedStream(fd int) error {
	kind, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_TYPE)
	if err != nil {
		return err
	}
	listening, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN)
	if err != nil {
		return err
	}
	if kind != syscall.SOCK_STREAM || listening != 1 {
		return errors.New("activation requires a listening stream socket")
	}
	return nil
}

// Bind before listen so permissions are final before any client can connect.
func bindQuerySocket(endpoint QueryEndpoint) (listener net.Listener, owned os.FileInfo, err error) {
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	file := os.NewFile(uintptr(fd), "query-listener")
	defer func() {
		err = errors.Join(err, file.Close())
	}()
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: endpoint.Path}); err != nil {
		return nil, nil, err
	}
	owned, err = os.Lstat(endpoint.Path)
	if err != nil {
		return nil, nil, err
	}
	uid, gid := -1, -1
	if endpoint.UID != nil {
		uid = *endpoint.UID
	}
	if endpoint.GID != nil {
		gid = *endpoint.GID
	}
	if uid != -1 || gid != -1 {
		if err := os.Chown(endpoint.Path, uid, gid); err != nil {
			return nil, owned, err
		}
	}
	if err := os.Chmod(endpoint.Path, endpoint.Mode); err != nil {
		return nil, owned, err
	}
	if err := validateQuerySocket(endpoint); err != nil {
		return nil, owned, err
	}
	if err := syscall.Listen(fd, endpoint.Limits.MaxConnections); err != nil {
		return nil, owned, err
	}
	listener, err = net.FileListener(file)
	if unix, ok := listener.(*net.UnixListener); ok {
		unix.SetUnlinkOnClose(false)
	}
	return listener, owned, err
}
