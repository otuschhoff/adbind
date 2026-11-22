package ldapproxy

import (
	"context"
	"errors"
	"fmt"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

var errCredentialRebind = errors.New("recoverable credential expired; protected live rebind required")

type credentialReadSession struct {
	readSession
	authority *credentialAuthority
}

// Current reports whether cached credential authority and the session remain valid.
func (s *credentialReadSession) Current() bool {
	return s.authority.valid() && s.readSession.Current()
}

// Search executes a query before the credential authority's absolute deadline.
func (s *credentialReadSession) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if !s.Current() {
		return nil, denied(52, "cached credential authority expired or invalidated")
	}
	ctx, cancel := context.WithDeadline(ctx, s.authority.match.absolute)
	defer cancel()
	result, err := s.readSession.Search(ctx, request)
	if err != nil {
		return result, fmt.Errorf("search with cached LDAP authority: %w", err)
	}
	return result, nil
}

func (b *Backend) authorizedRead(ctx context.Context, q Query, user *authorization, pinned *readLease, work *netutil.Work) (*readResult, error) {
	if !b.credentialStillValid(user) {
		return nil, denied(52, "cached credential authority expired or invalidated")
	}
	if user == nil || !user.cached || pinned != nil {
		return b.read(ctx, q, user, pinned)
	}
	b.authMu.Lock()
	auth := b.auth
	if b.closed {
		b.authMu.Unlock()
		return nil, denied(52, "cached authentication backend is closed")
	}
	b.credentialReads.Add(1)
	b.authMu.Unlock()
	transferred := false
	defer func() {
		if !transferred {
			b.credentialReads.Done()
		}
	}()
	if auth == nil || auth.credentials != user.credential.store {
		return nil, denied(52, "cached authentication policy changed")
	}
	if !auth.credentials.passwordAvailable(user.credential.match.token, b.credentialGeneration()) {
		return nil, errCredentialRebind
	}
	release, admitted := auth.admit(user.caller)
	if !admitted {
		return nil, denied(51, "authentication upgrade admission limit exceeded")
	}
	accountRelease, admitted := auth.account(user.identity)
	if !admitted {
		release()
		return nil, denied(51, "authentication upgrade account limit exceeded")
	}
	finish := func() { accountRelease(); release() }
	limit := auth.policy.MaxDCs
	if auth.policy.Mode == "single_dc" {
		limit = 1
	}
	credit := int64(limit*(MaxFrame+65536) + 65536)
	if work != nil {
		if !work.Acquire(userSessionCredit) {
			finish()
			return nil, denied(51, "authentication upgrade session limit exceeded")
		}
		if !work.Acquire(credit) {
			work.Release(userSessionCredit)
			finish()
			return nil, denied(51, "authentication upgrade worker or byte limit exceeded")
		}
	}
	ctx, cancel := context.WithDeadline(ctx, user.credential.match.absolute)
	defer cancel()
	candidates, excluded, err := b.bindCandidates(ctx, limit)
	if excluded > 0 {
		auth.stats.excluded.Add(uint64(excluded))
	}
	usable := false
	if warning, ok := err.(interface{ EligibleBindCandidates() bool }); ok {
		usable = warning.EligibleBindCandidates() && len(candidates) != 0
	}
	if err != nil && !credentialOutage(err) && !errors.Is(err, context.Canceled) {
		auth.credentials.observe(user.identity, nil, true)
	}
	if err != nil && !usable || ctx.Err() != nil {
		if work != nil {
			work.Release(credit)
			work.Release(userSessionCredit)
		}
		finish()
		return nil, denied(52, "protected authentication upgrade unavailable")
	}
	secret, ok := auth.credentials.copyPassword(user.credential.match.token, b.credentialGeneration())
	if !ok {
		if work != nil {
			work.Release(credit)
			work.Release(userSessionCredit)
		}
		finish()
		return nil, errCredentialRebind
	}
	hooks := &credentialHooks{backend: b, store: auth.credentials, generation: b.credentialGeneration()}
	decision := auth.raceWithHooks(ctx, user.identity, user.credential.match.dn, secret, candidates, finish, hooks)
	if decision.user != nil {
		decision.user.release = func() {
			if work != nil {
				work.Release(userSessionCredit)
			}
		}
	}
	transferred = true
	go func() {
		defer b.credentialReads.Done()
		<-decision.cleanup
		if work != nil {
			work.Release(credit)
			if decision.user == nil {
				work.Release(userSessionCredit)
			}
		}
	}()
	if decision.code != 0 {
		return nil, denied(decision.code, "protected authentication upgrade not confirmed")
	}
	temporary := decision.user
	for i, session := range temporary.sessions {
		temporary.sessions[i] = &credentialReadSession{session, user.credential}
	}
	auth.credentials.mu.Lock()
	auth.credentials.stats.Upgrades++
	auth.credentials.mu.Unlock()
	read, err := b.read(ctx, q, temporary, nil)
	if err != nil {
		temporary.close()
		return nil, err
	}
	read.lease.release = temporary.close
	return read, nil
}
