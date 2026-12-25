package domain

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/ldap/v3"
)

const (
	maxProxyReadSessions = 2
	maxMachineReadBytes  = 32 << 20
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
func (d *Domain) ProxyReadsEnabled() bool {
	return d != nil && d.domainState != nil && d.cfg.LDAPProxyReads
}

// ProxyReadHedgeEnabled reports whether configuration permits hedged LDAP reads.
// It does not test whether a secondary controller is available.
func (d *Domain) ProxyReadHedgeEnabled() bool {
	return d != nil && d.domainState != nil && !d.cfg.DisableLDAPReadHedge
}

// ProxyReadCacheGeneration returns an opaque cache key for the current domain,
// machine identity, LDAP topology and clients, and stopped status.
func (d *Domain) ProxyReadCacheGeneration() string {
	if d == nil || d.domainState == nil {
		return ""
	}
	d.mu.RLock()
	defer d.mu.RUnlock()
	hosts := make([]string, 0, len(d.dcClients))
	for host := range d.dcClients {
		hosts = append(hosts, host)
	}
	slices.Sort(hosts)

	// Hash state directly into sha256 using io.WriteString (sha256 implements
	// io.StringWriter) and stack uint64 buffers so hot-path cache checks avoid
	// strings.Builder, fmt.Fprintf, and string->[]byte conversions.
	hasher := sha256.New()
	var numBuf [8]byte
	var sepBuf [1]byte
	_, _ = io.WriteString(hasher, d.dnsDomain)
	_, _ = hasher.Write(sepBuf[:])
	_, _ = io.WriteString(hasher, string(d.cfg.CredentialBackend))
	_, _ = hasher.Write(sepBuf[:])
	_, _ = io.WriteString(hasher, d.cfg.KerberosPrincipal)
	_, _ = hasher.Write(sepBuf[:])
	binary.BigEndian.PutUint64(numBuf[:], d.ldapTopologyGeneration)
	_, _ = hasher.Write(numBuf[:])
	for _, host := range hosts {
		_, _ = hasher.Write(sepBuf[:])
		_, _ = io.WriteString(hasher, host)
		_, _ = hasher.Write(sepBuf[:])
		var ptr uint64
		if client := d.dcClients[host]; client != nil {
			ptr = uint64(reflect.ValueOf(client).Pointer())
		}
		binary.BigEndian.PutUint64(numBuf[:], ptr)
		_, _ = hasher.Write(numBuf[:])
		binary.BigEndian.PutUint64(numBuf[:], d.ldapGeneration[host])
		_, _ = hasher.Write(numBuf[:])
	}
	select {
	case <-d.stopCh:
		_, _ = io.WriteString(hasher, "\x00stopped")
	default:
	}
	var sum [sha256.Size]byte
	hasher.Sum(sum[:0])
	return hex.EncodeToString(sum[:])
}

// DC returns the FQDN of the controller pinned by the lease.
func (s *ProxyReadSession) DC() string {
	if s == nil {
		return ""
	}
	return s.candidate.fqdn
}

// Identity returns the configured machine Kerberos principal, not a user identity.
func (s *ProxyReadSession) Identity() string {
	if s == nil || s.domain == nil || s.domain.domainState == nil {
		return ""
	}
	return s.domain.cfg.KerberosPrincipal
}

// IsMachine reports that the session reads under machine credentials.
func (s *ProxyReadSession) IsMachine() bool { return true }

// Current reports whether the open lease still points to a registered client
// that is ready for protected reads on a running domain.
func (s *ProxyReadSession) Current() bool {
	return s != nil && s.domain != nil && s.domain.domainState != nil && s.candidate.client != nil &&
		!s.closed.Load() && s.sameGeneration() && s.candidate.client.ProxyReadReady()
}

func (s *ProxyReadSession) sameGeneration() bool {
	if s == nil || s.domain == nil || s.domain.domainState == nil {
		return false
	}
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
	if s != nil && s.closed.CompareAndSwap(false, true) && s.release != nil {
		s.release()
	}
}

// Search runs a protected proxy read on the pinned controller, subject to
// controller admission and a two-second timeout, without failover.
func (s *ProxyReadSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return s.search(ctx, request, false, 0)
}

func (s *ProxyReadSession) search(ctx context.Context, request *ldap.SearchRequest, machine bool, maxBytes int) (*ldap.SearchResult, error) {
	if ctx == nil {
		return nil, errors.New("proxy read requires context")
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve caller context sentinel before router admission.
	}
	if s == nil || s.domain == nil || s.domain.domainState == nil || s.domain.router == nil || s.candidate.client == nil || !s.Current() {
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
	attemptCtx, cancel := context.WithTimeout(ctx, proxySearchTimeout)
	defer cancel()
	var (
		result *ldap.SearchResult
		err    error
	)
	if machine {
		result, err = s.candidate.client.BoundedMachineReadContext(attemptCtx, request, maxBytes)
	} else {
		result, err = s.candidate.client.ProxyReadContext(attemptCtx, request)
	}
	feedback := proxyReadFeedback(ctx, s.sameGeneration(), err)
	s.domain.router.FinishAttempt(attempt, feedback)
	if ctx.Err() == nil && dcrouter.ClassifyError(err) == dcrouter.FailureTransport {
		s.domain.retireLDAPCandidate(s.candidate)
	}
	return result, err //nolint:wrapcheck // Preserve exact LDAP and transport error identity from ProxyReadContext/BoundedMachineReadContext.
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
	return d.borrowReadSessions(maxProxyReadSessions)
}

// MachineReadSession provides bounded machine LDAP reads on a pinned
// controller. Close releases the underlying lease.
type MachineReadSession struct{ *ProxyReadSession }

// Metrics returns the collector used for the pinned directory session.
func (s *MachineReadSession) Metrics() *stats.Collector {
	if s == nil || s.ProxyReadSession == nil || s.domain == nil || s.domain.domainState == nil {
		return nil
	}
	return s.domain.cfg.Metrics
}

// Search runs a bounded machine LDAP read with a 32 MiB response limit.
func (s *MachineReadSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if s == nil || s.ProxyReadSession == nil {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: ErrProxyEligibility}
	}
	return s.search(ctx, request, true, maxMachineReadBytes)
}

// SearchBounded runs a machine LDAP read with a caller-supplied response limit
// between 1 byte and 32 MiB, inclusive.
func (s *MachineReadSession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	if s == nil || s.ProxyReadSession == nil {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: ErrProxyEligibility}
	}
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
	if d == nil || d.domainState == nil || !d.cfg.LDAPProxyReads || limit <= 0 {
		return nil, &ldap.Error{ResultCode: ldap.LDAPResultUnavailable, Err: ErrProxyEligibility}
	}
	sessions := make([]*ProxyReadSession, 0, limit)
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
