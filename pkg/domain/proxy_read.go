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

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/ldap/v3"
)

// ProxyReadSession leases a protected machine LDAP client on one controller.
// Call Close to release the lease.
type ProxyReadSession struct {
	domain    *Domain
	candidate ldapClientCandidate
	release   func()
	closed    atomic.Bool
}

// ProxyReadsEnabled reports whether protected proxy reads are configured.
func (d *Domain) ProxyReadsEnabled() bool { return d != nil && d.cfg.LDAPProxyReads }

// ProxyReadHedgeEnabled reports whether configuration permits hedged LDAP reads.
// It does not test whether a secondary controller is available.
func (d *Domain) ProxyReadHedgeEnabled() bool {
	return d != nil && !d.cfg.DisableLDAPReadHedge
}

// ProxyReadCacheGeneration returns an opaque cache key for the current domain,
// machine identity, LDAP topology and clients, and stopped status.
func (d *Domain) ProxyReadCacheGeneration() string {
	d.mu.RLock()
	defer d.mu.RUnlock()
	hosts := make([]string, 0, len(d.dcClients))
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

// DC returns the FQDN of the controller pinned by the lease.
func (s *ProxyReadSession) DC() string { return s.candidate.fqdn }

// Identity returns the configured machine Kerberos principal, not a user identity.
func (s *ProxyReadSession) Identity() string { return s.domain.cfg.KerberosPrincipal }

// IsMachine reports that the session reads under machine credentials.
func (s *ProxyReadSession) IsMachine() bool { return true }

// Current reports whether the open lease still points to a registered client
// that is ready for protected reads on a running domain.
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

// Close releases the lease once. It also accepts a nil receiver.
func (s *ProxyReadSession) Close() {
	if s != nil && s.closed.CompareAndSwap(false, true) {
		s.release()
	}
}

// Search runs a protected proxy read on the pinned controller, subject to
// controller admission and a two-second timeout, without failover.
func (s *ProxyReadSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.search(ctx, request, false, 0)
}

func (s *ProxyReadSession) search(ctx context.Context, request *ldap.SearchRequest, machine bool, maxBytes int) (*ldap.SearchResult, error) {
	if !s.Current() {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: ErrProxyEligibility}
	}
	attempt, admitted := s.domain.router.BeginAttempt(s.DC(), dcrouter.DCRoleLDAP)
	if !admitted {
		health := s.domain.router.Health(s.DC(), dcrouter.DCRoleLDAP)
		if !connectivityHealth(health, time.Now()) {
			return nil, &ldap.Error{ResultCode: ldap.LDAPResultBusy, Err: ErrProxyEligibility}
		}
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultBusy, Err: errors.New("owning DC is in connectivity backoff")}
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

// MachineReadSession provides bounded machine LDAP reads on a pinned
// controller. Close releases the underlying lease.
type MachineReadSession struct{ *ProxyReadSession }

// Metrics returns the collector used for the pinned directory session.
func (s *MachineReadSession) Metrics() *stats.Collector { return s.domain.cfg.Metrics }

// Search runs a bounded machine LDAP read with a 32 MiB response limit.
func (s *MachineReadSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.search(ctx, request, true, 32<<20)
}

// SearchBounded runs a machine LDAP read with a caller-supplied response limit
// between 1 byte and 32 MiB, inclusive.
func (s *MachineReadSession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	return s.search(ctx, request, true, maxBytes)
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
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: ErrProxyEligibility}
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
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: ErrProxyEligibility}
	}
	return sessions, nil
}
