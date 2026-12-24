package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

// PipeName derives the versioned local control-pipe name for a service instance.
func PipeName(name string) (string, error) {
	if err := validName(name); err != nil {
		return "", err
	}
	return `\\.\pipe\` + name + `.control.v1`, nil
}

type pipeOwner struct {
	state    windowsplatform.State
	listener net.Listener
	mu       sync.Mutex
	active   map[net.Conn]bool
	closed   bool
	done     chan struct{}
	wg       sync.WaitGroup
	closeErr error
}

func (p *pipeOwner) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.done
		return p.closeErr
	}
	p.closed = true
	connections := make([]net.Conn, 0, len(p.active))
	for connection := range p.active {
		connections = append(connections, connection)
	}
	p.mu.Unlock()
	err := p.listener.Close()
	for _, connection := range connections {
		err = errors.Join(err, connection.Close())
	}
	p.wg.Wait()
	err = errors.Join(err, p.state.Close())
	p.closeErr = err
	close(p.done)
	return err
}

func openPlatform(r *runtimeOwner) (io.Closer, error) {
	name, err := PipeName(r.opts.Name)
	if err != nil {
		return nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("read control pipe process token user: %w", err)
	}
	owner := user.User.Sid.String()
	descriptor, readers, err := pipeSecurity(owner, r.opts.ReaderSIDs)
	if err != nil {
		return nil, err
	}
	state, err := windowsplatform.OpenState(r.opts.StateDirectory)
	if err != nil {
		return nil, fmt.Errorf("open control pipe state directory: %w", err)
	}
	listener, err := winio.ListenPipe(name, &winio.PipeConfig{
		SecurityDescriptor: descriptor,
		InputBufferSize:    4096, OutputBufferSize: 4096,
	})
	if err != nil {
		return nil, errors.Join(err, state.Close())
	}
	p := &pipeOwner{state: state, listener: listener, active: make(map[net.Conn]bool), done: make(chan struct{})}
	p.wg.Add(1)
	go p.accept(r, readers)
	return p, nil
}

func pipeSecurity(owner string, readerSIDs []string) (string, map[string]bool, error) {
	readers := map[string]bool{owner: true}
	var descriptor strings.Builder
	descriptor.WriteString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;")
	descriptor.WriteString(owner)
	descriptor.WriteByte(')')
	for _, raw := range readerSIDs {
		sid, err := windows.StringToSid(raw)
		if err != nil || sid.String() != raw {
			return "", nil, errors.New("control reader requires a canonical Windows SID")
		}
		if readers[raw] {
			continue
		}
		// GENERIC_WRITE would allow creating additional server instances.
		descriptor.WriteString("(A;;0x0012008b;;;")
		descriptor.WriteString(raw)
		descriptor.WriteByte(')')
		readers[raw] = true
	}
	return descriptor.String(), readers, nil
}

func (p *pipeOwner) accept(r *runtimeOwner, readers map[string]bool) {
	defer p.wg.Done()
	for {
		connection, err := p.listener.Accept()
		if err != nil {
			p.mu.Lock()
			closed := p.closed
			p.mu.Unlock()
			if !closed {
				r.diagnostic("control_accept_failed")
				r.fail(errors.New("control listener failed"))
			}
			return
		}
		p.mu.Lock()
		if p.closed || len(p.active) >= 16 {
			p.mu.Unlock()
			closePipeConnection(r, connection)
			continue
		}
		p.active[connection] = true
		p.wg.Add(1)
		p.mu.Unlock()
		go p.serve(r, connection, readers)
	}
}

func (p *pipeOwner) serve(r *runtimeOwner, connection net.Conn, readers map[string]bool) {
	defer p.wg.Done()
	defer func() {
		p.mu.Lock()
		delete(p.active, connection)
		p.mu.Unlock()
		closePipeConnection(r, connection)
	}()
	resolve := func(conn net.Conn) (subject, error) { return pipeSubject(conn, readers) }
	if err := r.handle(connection, resolve); err != nil {
		r.diagnostic("control_request_failed")
	}
}

func closePipeConnection(r *runtimeOwner, connection net.Conn) {
	if err := connection.Close(); err != nil {
		r.diagnostic("control_close_failed")
	}
}

func pipeSubject(connection net.Conn, readers map[string]bool) (_ subject, err error) {
	file, ok := connection.(interface{ Fd() uintptr })
	if !ok {
		return subject{}, errors.New("control connection lacks native pipe handle")
	}
	runtime.LockOSThread()
	impersonate := windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")
	if success, _, callErr := impersonate.Call(file.Fd()); success == 0 {
		runtime.UnlockOSThread()
		return subject{}, fmt.Errorf("impersonate named pipe client: %w", callErr)
	}
	defer func() {
		revertErr := windows.RevertToSelf()
		err = errors.Join(err, revertErr)
		// On failure, Go terminates this locked OS thread when the goroutine
		// exits instead of returning an impersonated thread to the pool.
		if revertErr == nil {
			runtime.UnlockOSThread()
		} else {
			diagnosticTo(nil, "control_impersonation_revert_failed")
			runtime.Goexit()
		}
	}()
	var token windows.Token
	if openTokenErr := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &token); openTokenErr != nil {
		return subject{}, fmt.Errorf("open control client thread token: %w", openTokenErr)
	}
	defer func() { err = errors.Join(err, token.Close()) }()
	return readPipeSubject(token, readers)
}

func readPipeSubject(token windows.Token, readers map[string]bool) (subject, error) {
	user, err := token.GetTokenUser()
	if err != nil {
		return subject{}, fmt.Errorf("read control client token user: %w", err)
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return subject{}, fmt.Errorf("resolve built-in administrators SID: %w", err)
	}
	admin, err := token.IsMember(admins)
	if err != nil {
		return subject{}, fmt.Errorf("check control client administrator membership: %w", err)
	}
	sid := user.User.Sid.String()
	reader := readers[sid]
	for raw := range readers {
		if reader {
			break
		}
		group, err := windows.StringToSid(raw)
		if err != nil {
			return subject{}, fmt.Errorf("decode control reader group SID: %w", err)
		}
		member, err := token.IsMember(group)
		if err != nil {
			return subject{}, fmt.Errorf("check control client reader group membership: %w", err)
		}
		reader = member
	}
	return subject{reader: reader, admin: admin || sid == "S-1-5-18"}, nil
}

// Call authenticates the server PID against a separately trusted SCM/process
// observation before sending data. No unauthenticated pipe-name-only client.
func Call(ctx context.Context, name string, expectedPID uint32, request Request) (_ Response, err error) {
	path, err := PipeName(name)
	if err != nil || expectedPID == 0 {
		return Response{}, errors.Join(errors.New("control call requires a valid name and trusted server PID"), err)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	connection, err := winio.DialPipeAccessImpLevel(ctx, path, windows.FILE_GENERIC_READ|windows.FILE_WRITE_DATA, winio.PipeImpLevelIdentification)
	if err != nil {
		return Response{}, fmt.Errorf("dial local control pipe: %w", err)
	}
	defer func() { err = errors.Join(err, connection.Close()) }()
	native, ok := connection.(interface{ Fd() uintptr })
	if !ok {
		return Response{}, errors.New("control client lacks a native handle")
	}
	var pid uint32
	if serverProcessErr := windows.GetNamedPipeServerProcessId(windows.Handle(native.Fd()), &pid); serverProcessErr != nil || pid != expectedPID {
		return Response{}, errors.Join(errors.New("control server process identity mismatch"), serverProcessErr)
	}
	deadline, _ := ctx.Deadline()
	if setDeadlineErr := connection.SetDeadline(deadline); setDeadlineErr != nil {
		return Response{}, fmt.Errorf("set control pipe deadline: %w", setDeadlineErr)
	}
	stopped := make(chan struct{})
	var cancellationClose error
	stop := context.AfterFunc(ctx, func() {
		cancellationClose = connection.Close()
		close(stopped)
	})
	defer func() {
		if !stop() {
			<-stopped
			err = errors.Join(err, ctx.Err(), cancellationClose)
		}
	}()
	if err := writeFrame(connection, request); err != nil {
		return Response{}, err
	}
	var response Response
	if err := readFrame(connection, &response); err != nil {
		return Response{}, err
	}
	if err := validateResponse(request, response, name, expectedPID); err != nil {
		return Response{}, err
	}
	return response, nil
}

func (r *runtimeOwner) fail(err error) {
	r.mu.Lock()
	r.failure = errors.Join(r.failure, err)
	r.mu.Unlock()
	r.cancel()
}
