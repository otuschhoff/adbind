package ldapproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/listeners"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

// Endpoint owns a configured LDAP listener and its admitted connections.
type Endpoint struct {
	logger *logging.Logger

	listener   net.Listener
	work       *netutil.Work
	failed     chan error
	wg         sync.WaitGroup
	closeOnce  sync.Once
	closeErr   error
	unregister func()
}

// StartEndpoint starts an LDAP endpoint using the server's connection handler.
func (s *Server) StartEndpoint(ctx context.Context, endpoint listeners.Endpoint, guard *netutil.LoopGuard) (*Endpoint, error) {
	return s.StartEndpointWithHandler(ctx, endpoint, guard, s.ServeConnection)
}

// StartEndpointWithHandler keeps socket/admission ownership stable while the
// handler borrows a validated LDAP generation for each connection.
func (s *Server) StartEndpointWithHandler(ctx context.Context, endpoint listeners.Endpoint, guard *netutil.LoopGuard, serve func(net.Conn, *netutil.Work)) (*Endpoint, error) {
	if s == nil {
		return nil, errors.New("LDAP server is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := listeners.Validate([]listeners.Endpoint{endpoint}); err != nil {
		return nil, fmt.Errorf("validate ldap proxy listener: %w", err)
	}
	if serve == nil || !endpoint.Enabled || endpoint.Service != "ldap" || endpoint.Transport != "tcp" || endpoint.Address.Addr() != s.bound {
		return nil, errors.New("LDAP endpoint must match its prepared listener policy")
	}
	endpoint.AllowedClients = slices.Clone(endpoint.AllowedClients)
	listener, err := (&net.ListenConfig{}).Listen(ctx, endpoint.Network(), endpoint.Address.String())
	if err != nil {
		return nil, fmt.Errorf("open ldap proxy listener: %w", err)
	}
	e := &Endpoint{
		logger:   s.logger,
		listener: listener, work: netutil.NewWork(s.limits), failed: make(chan error, 1),
		unregister: guard.Register([]netip.AddrPort{endpoint.Address}),
	}
	e.wg.Go(func() {
		e.acceptSafe(endpoint, serve)
	})
	e.startRenewalWatcher(s)
	return e, nil
}

func (e *Endpoint) startRenewalWatcher(s *Server) {
	if s.expires.IsZero() {
		return
	}
	delay := time.Until(s.expires.Add(-certRenewalWarningWindow))
	if delay <= 0 {
		s.warnRenewal()
		return
	}
	e.wg.Go(func() {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-e.work.Context.Done():
		case <-timer.C:
			s.warnRenewal()
		}
	})
}

func (e *Endpoint) acceptSafe(endpoint listeners.Endpoint, serve func(net.Conn, *netutil.Work)) {
	defer func() {
		if recovered := recover(); recovered != nil {
			select {
			case e.failed <- fmt.Errorf("panic in LDAP proxy accept loop: %v", recovered):
			default:
			}
		}
	}()
	e.accept(endpoint, serve)
}

func (e *Endpoint) accept(endpoint listeners.Endpoint, serve func(net.Conn, *netutil.Work)) {
	for {
		conn, err := e.listener.Accept()
		if err != nil {
			select {
			case e.failed <- err:
			default:
			}
			return
		}
		if !endpoint.Allows(conn.RemoteAddr()) || !e.work.Add(conn) {
			e.rejectConn(conn)
			continue
		}
		go e.serveAdmittedConn(conn, serve)
	}
}

func (e *Endpoint) rejectConn(conn net.Conn) {
	if e.logger != nil {
		e.logger.Debugf("[LDAP-SVC] peer or connection admission rejected")
	}
	if err := conn.Close(); err != nil && e.logger != nil {
		e.logger.Debugf("[LDAP-SVC] rejected connection close failed")
	}
}

func (e *Endpoint) serveAdmittedConn(conn net.Conn, serve func(net.Conn, *netutil.Work)) {
	defer e.work.Remove(conn)
	defer func() {
		if recovered := recover(); recovered != nil && e.logger != nil {
			e.logger.Errorf("[LDAP-SVC] recovered panic in connection handler: %v", recovered)
		}
	}()
	serve(conn, e.work)
}

// Done reports terminal listener failures for the endpoint.
func (e *Endpoint) Done() <-chan error {
	if e == nil {
		return nil
	}
	return e.failed
}

// Close stops endpoint admission and drains all owned connection work.
func (e *Endpoint) Close() error {
	if e == nil {
		return nil
	}
	e.closeOnce.Do(func() {
		e.work.Stop()
		if err := e.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			e.closeErr = err
		}
	})
	e.wg.Wait()
	err := errors.Join(e.closeErr, e.work.Wait())
	if err == nil && e.unregister != nil {
		e.unregister()
	}
	return err
}
