package ldapproxy

import (
	"context"
	"fmt"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

type credentialAuthority struct {
	match   credentialMatch
	store   *credentialStore
	backend *Backend
}

func (authority *credentialAuthority) valid() bool {
	return authority.store.valid(authority.match.token, authority.backend.credentialGeneration())
}

type credentialHooks struct {
	backend          *Backend
	store            *credentialStore
	generation, name string
	revision         uint64
	insert           bool
	previous         *credentialMatch
}

func (b *Backend) credentialGeneration() string {
	generation := ""
	if b.credentialGenerationSource != nil {
		generation = b.credentialGenerationSource()
	}
	return fmt.Sprintf("%s:%d", generation, ldapcache.QueryRevision())
}

// CredentialSnapshot returns a point-in-time copy of credential-cache metrics.
func (b *Backend) CredentialSnapshot() CredentialStats {
	b.authMu.Lock()
	auth := b.auth
	b.authMu.Unlock()
	if auth == nil || auth.credentials == nil {
		return CredentialStats{}
	}
	return auth.credentials.snapshot(b.credentialGeneration())
}

// InvalidateCredentials clears all cached authorization retained by the backend.
func (b *Backend) InvalidateCredentials() {
	b.authMu.Lock()
	defer b.authMu.Unlock()
	if b.auth != nil && b.auth.credentials != nil {
		b.auth.credentials.clear(false)
	}
}

func (b *Backend) observeCredentialsDirectory(result *ldap.SearchResult) {
	b.authMu.Lock()
	auth := b.auth
	b.authMu.Unlock()
	if auth != nil && auth.credentials != nil {
		auth.credentials.observeDirectory(result)
	}
}

// Close invalidates backend credentials and cached query state.
func (b *Backend) Close() {
	b.authMu.Lock()
	b.closed = true
	if b.auth != nil && b.auth.credentials != nil {
		b.auth.credentials.close()
	}
	b.authMu.Unlock()
	b.InvalidateCache()
}

// CloseAndDrain keeps a retired domain alive until cached-query password races
// have relinquished their loser sessions and admission reservations.
func (b *Backend) CloseAndDrain() {
	b.Close()
	b.credentialReads.Wait()
}

func (b *Backend) available() bool {
	b.authMu.Lock()
	defer b.authMu.Unlock()
	return !b.closed
}

func cachedDecision(ctx context.Context, a *authenticator, b *Backend, match credentialMatch, outage bool, release func()) bindDecision {
	accountRelease, ok := a.account(match.identity)
	if !ok {
		clearDecision := completedDecision(51)
		release()
		return clearDecision
	}
	defer accountRelease()
	defer release()
	authority := &credentialAuthority{match, a.credentials, b}
	if ctx.Err() != nil || !authority.valid() {
		return completedDecision(52)
	}
	a.credentials.hit(outage)
	decision := completedDecision(0)
	decision.user = &authorization{identity: match.identity, cached: true, credential: authority}
	decision.source = "cache_fresh"
	if outage {
		decision.source = "cache_outage"
	}
	return decision
}

func completedDecision(code uint16) bindDecision {
	done := make(chan struct{})
	close(done)
	return bindDecision{code: code, cleanup: done}
}

func (b *Backend) authenticate(ctx context.Context, a *authenticator, name string, password []byte, release func()) bindDecision {
	return b.authenticateWithMode(ctx, a, name, password, release, false)
}

func (b *Backend) authenticateWithMode(ctx context.Context, a *authenticator, name string, password []byte, release func(), forceLive bool) bindDecision {
	if ctx.Err() != nil || !b.available() {
		clear(password)
		release()
		return completedDecision(52)
	}
	if a.credentials == nil {
		return b.authenticateLive(ctx, a, name, password, release, nil)
	}
	generation := b.credentialGeneration()
	match, matched := a.credentials.match(name, password, generation)
	mayFallback := matched && !forceLive && match.absolute.After(a.now())
	outage := b.credentialOutageState != nil && b.credentialOutageState()
	if mayFallback && (match.fresh || outage) {
		defer clear(password)
		return cachedDecision(ctx, a, b, match, !match.fresh, release)
	}
	hooks := &credentialHooks{
		backend: b, store: a.credentials, generation: generation, name: name,
		revision: a.credentials.revisionFor(generation), insert: true,
	}
	if matched {
		hooks.previous = &match
	}
	released := make(chan struct{})
	attempt := ctx
	if mayFallback {
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			// Reserve bounded time to join canceled attempts, inspect every
			// completed hazard and publish fallback before the caller deadline.
			grace := min(500*time.Millisecond, remaining/10)
			var cancel context.CancelFunc
			attempt, cancel = context.WithDeadline(ctx, deadline.Add(-grace))
			defer cancel()
		}
	}
	decision := b.authenticateLive(attempt, a, name, password, func() { release(); close(released) }, hooks)
	if decision.code == 0 {
		return decision
	}
	if !mayFallback || !decision.outageOnly || ctx.Err() != nil || !match.absolute.After(a.now()) {
		return decision
	}
	return b.completeOutageFallback(ctx, a, match, decision, released)
}

func (b *Backend) completeOutageFallback(ctx context.Context, a *authenticator, match credentialMatch, decision bindDecision, released <-chan struct{}) bindDecision {
	// The live account reservation belongs to cleanup; do not bypass it.
	select {
	case <-decision.cleanup:
		<-released
	case <-ctx.Done():
		return decision
	}
	if !a.credentials.valid(match.token, b.credentialGeneration()) {
		return decision
	}
	if !decision.accountAdmitted {
		return cachedDecision(ctx, a, b, match, true, func() {})
	}
	if ctx.Err() == nil {
		decision.user = &authorization{identity: match.identity, cached: true, credential: &credentialAuthority{match, a.credentials, b}}
		decision.code, decision.source = 0, "cache_outage"
		a.credentials.hit(true)
	}
	return decision
}

func (b *Backend) credentialStillValid(user *authorization) bool {
	return user == nil || !user.cached || user.credential != nil && user.credential.valid()
}
