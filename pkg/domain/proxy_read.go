package domain

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

type ProxyReadSession struct {
	domain    *Domain
	candidate ldapClientCandidate
	release   func()
	closed    atomic.Bool
}

func (d *Domain) ProxyReadsEnabled() bool { return d != nil && d.cfg.LDAPProxyReads }
func (d *Domain) ProxyReadHedgeEnabled() bool {
	return d != nil && !d.cfg.DisableLDAPReadHedge
}

func (d *Domain) ProxyReadCacheGeneration() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	var hosts []string
	for host := range d.dcClients {
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)
	var state strings.Builder
	fmt.Fprintf(&state, "%s:%s:%s:%d", d.dnsDomain, d.cfg.CredentialBackend, d.cfg.KerberosPrincipal, d.ldapTopologyGeneration)
	for _, host := range hosts {
		fmt.Fprintf(&state, "\x00%s:%p:%d", host, d.dcClients[host], d.ldapGeneration[host])
	}
	select {
	case <-d.stopCh:
		state.WriteString("\x00stopped")
	default:
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(state.String())))
}

func (s *ProxyReadSession) DC() string       { return s.candidate.fqdn }
func (s *ProxyReadSession) Identity() string { return s.domain.cfg.KerberosPrincipal }
func (s *ProxyReadSession) IsMachine() bool  { return true }

func (s *ProxyReadSession) Current() bool {
	return s != nil && !s.closed.Load() && s.sameGeneration() && s.candidate.client.ProxyReadReady()
}

func (s *ProxyReadSession) sameGeneration() bool {
	select {
	case <-s.domain.stopCh:
		return false
	default:
	}
	s.domain.mu.RLock()
	defer s.domain.mu.RUnlock()
	return s.domain.dcClients[s.candidate.fqdn] == s.candidate.client
}

func (s *ProxyReadSession) Close() {
	if s != nil && s.closed.CompareAndSwap(false, true) {
		s.release()
	}
}

func (s *ProxyReadSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.search(ctx, request, false, 0)
}

func (s *ProxyReadSession) search(ctx context.Context, request *ldap.SearchRequest, machine bool, maxBytes int) (*ldap.SearchResult, error) {
	if !s.Current() {
		return nil, ldap.NewError(ldap.LDAPResultUnavailable, ErrProxyEligibility)
	}
	attempt, admitted := s.domain.router.BeginAttempt(s.DC(), dcrouter.DCRoleLDAP)
	if !admitted {
		health := s.domain.router.Health(s.DC(), dcrouter.DCRoleLDAP)
		if !connectivityHealth(health, time.Now()) {
			return nil, ldap.NewError(ldap.LDAPResultBusy, ErrProxyEligibility)
		}
		return nil, ldap.NewError(ldap.LDAPResultBusy, errors.New("owning DC is in connectivity backoff"))
	}
	attemptCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	read := s.candidate.client.ProxyReadContext
	if machine {
		read = func(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
			return s.candidate.client.BoundedMachineReadContext(ctx, request, maxBytes)
		}
	}
	result, err := read(attemptCtx, request)
	feedback := proxyReadFeedback(ctx, s.sameGeneration(), err)
	s.domain.router.FinishAttempt(attempt, feedback)
	if ctx.Err() == nil && dcrouter.ClassifyError(err) == dcrouter.FailureTransport {
		s.domain.retireLDAPCandidate(s.candidate)
	}
	return result, err
}

func proxyReadFeedback(ctx context.Context, current bool, err error) error {
	if !current || ctx.Err() != nil && !errors.Is(context.Cause(ctx), netutil.ErrReadAttemptTimeout) {
		return context.Canceled
	}
	return err
}

// BorrowProxyReadSessions leases at most two already authenticated machine
// connections from shared discovery/health ordering. It never opens a user bind.
func (d *Domain) BorrowProxyReadSessions() ([]*ProxyReadSession, error) {
	return d.borrowReadSessions(2)
}

type MachineReadSession struct{ *ProxyReadSession }

func (s *MachineReadSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.ProxyReadSession.search(ctx, request, true, 32<<20)
}

func (s *MachineReadSession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	return s.ProxyReadSession.search(ctx, request, true, maxBytes)
}

// BorrowMachineReadSession pins one shared protected connection. It never
// enables a listener or continues a page on a replacement DC/session.
func (d *Domain) BorrowMachineReadSession() (*MachineReadSession, error) {
	sessions, err := d.borrowReadSessions(1)
	if err != nil {
		return nil, err
	}
	return &MachineReadSession{sessions[0]}, nil
}

func (d *Domain) borrowReadSessions(limit int) ([]*ProxyReadSession, error) {
	if d == nil || !d.cfg.LDAPProxyReads {
		return nil, ldap.NewError(ldap.LDAPResultUnavailable, ErrProxyEligibility)
	}
	var sessions []*ProxyReadSession
	for _, candidate := range d.orderedLDAPClients() {
		if !candidate.client.ProxyReadReady() {
			continue
		}
		release, ok := d.borrowLDAPClient(candidate)
		if !ok {
			continue
		}
		sessions = append(sessions, &ProxyReadSession{domain: d, candidate: candidate, release: release})
		if len(sessions) == limit {
			break
		}
	}
	if len(sessions) == 0 {
		return nil, ldap.NewError(ldap.LDAPResultUnavailable, ErrProxyEligibility)
	}
	return sessions, nil
}
