// Package ldapproxy implements the bounded protected LDAP proxy service.
package ldapproxy

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

const (
	authStateLimit        = 8192
	authRateEntryTTL      = 5 * time.Minute
	authRateSweepInterval = time.Minute
)

type bindCandidate struct {
	dc   string
	id   string
	bind func(context.Context, string, string, []byte) (readSession, error)
}

type authRate struct {
	next, expires time.Time
	active        bool
}

type authenticator struct {
	logger *logging.Logger

	policy      config.EffectiveAuth
	now         func() time.Time
	mu          sync.Mutex
	active      int
	rates       map[[32]byte]authRate
	lastSweep   time.Time
	stats       authCounters
	credentials *credentialStore
}

type authCounters struct {
	started, rejected, selected, excluded, attempts, successes, negatives, unavailable, cleanupFailures atomic.Uint64
	reasons                                                                                             [9]atomic.Uint64
}

// AuthStats summarizes admission, authentication, and cleanup activity.
type AuthStats struct {
	Started, Rejected, Selected, Excluded, Attempts, Successes, Negatives, Unavailable, CleanupFailures uint64
	Active, RateEntries                                                                                 int
	CredentialReasons                                                                                   map[string]uint64
}

func (a *authenticator) snapshot() AuthStats {
	a.mu.Lock()
	defer a.mu.Unlock()
	stats := AuthStats{
		Started: a.stats.started.Load(), Rejected: a.stats.rejected.Load(), Selected: a.stats.selected.Load(), Excluded: a.stats.excluded.Load(),
		Attempts: a.stats.attempts.Load(), Successes: a.stats.successes.Load(), Negatives: a.stats.negatives.Load(), Unavailable: a.stats.unavailable.Load(),
		CleanupFailures: a.stats.cleanupFailures.Load(), Active: a.active, RateEntries: len(a.rates), CredentialReasons: make(map[string]uint64),
	}
	reasons := [...]string{
		"credentials", "unknown_account", "bad_password", "logon_restriction",
		"password_expired", "account_disabled", "account_expired", "password_reset_required", "account_locked",
	}
	for index, reason := range reasons {
		stats.CredentialReasons[reason] = a.stats.reasons[index].Load()
	}
	return stats
}

// AuthSnapshot returns a point-in-time copy of backend authentication counters.
func (b *Backend) AuthSnapshot() AuthStats {
	if b == nil {
		return AuthStats{}
	}
	b.authMu.Lock()
	defer b.authMu.Unlock()
	if b.auth == nil {
		return AuthStats{}
	}
	return b.auth.snapshot()
}

func (b *Backend) configureAuth(policy config.EffectiveAuth) (*authenticator, error) {
	auth, err := newAuthenticator(b.logger, policy)
	if err != nil {
		return nil, err
	}
	b.authMu.Lock()
	defer b.authMu.Unlock()
	if b.closed {
		return nil, errors.New("LDAP backend is closed")
	}
	if b.auth != nil {
		if b.auth.policy != auth.policy {
			return nil, errors.New("an LDAP backend cannot share incompatible authentication policies")
		}
		return b.auth, nil
	}
	b.auth = auth
	return auth, nil
}

func normalizeAuthPolicy(policy config.EffectiveAuth) (config.EffectiveAuth, error) {
	if policy.Mode == "" {
		policy.Mode = authModeSingleDC
	}
	if policy.Deadline == 0 {
		policy.Deadline = 10 * time.Second
	}
	if policy.MaxDCs == 0 {
		policy.MaxDCs = 3
	}
	if policy.MaxConcurrent == 0 {
		policy.MaxConcurrent = 64
	}
	if policy.CallerRatePerSecond == 0 {
		policy.CallerRatePerSecond = 10
	}
	if policy.AccountRatePerSecond == 0 {
		policy.AccountRatePerSecond = 1
	}
	if !validAuthPolicyBounds(policy) {
		return config.EffectiveAuth{}, errors.New("invalid LDAP authentication policy")
	}
	var err error
	policy.PasswordCache, err = normalizePasswordPolicy(policy.PasswordCache)
	if err != nil {
		return config.EffectiveAuth{}, err
	}
	return policy, nil
}

func validAuthPolicyBounds(policy config.EffectiveAuth) bool {
	if (policy.Mode != authModeSingleDC && policy.Mode != "race") || policy.Deadline < time.Second || policy.Deadline > 30*time.Second {
		return false
	}
	if policy.MaxDCs < 1 || policy.MaxDCs > 8 || policy.MaxConcurrent < 1 || policy.MaxConcurrent > 4096 {
		return false
	}
	return policy.CallerRatePerSecond >= 1 && policy.CallerRatePerSecond <= 1000 &&
		policy.AccountRatePerSecond >= 1 && policy.AccountRatePerSecond <= 1000
}

func newAuthenticator(appLogger *logging.Logger, policy config.EffectiveAuth) (*authenticator, error) {
	policy, err := normalizeAuthPolicy(policy)
	if err != nil {
		return nil, err
	}
	auth := &authenticator{logger: appLogger, policy: policy, now: time.Now, rates: make(map[[32]byte]authRate)}
	if policy.PasswordCache.Enabled {
		auth.credentials, err = newCredentialStore(policy.PasswordCache, func() time.Time { return auth.now() })
		if err != nil {
			return nil, fmt.Errorf("prepare LDAP credential cache: %w", err)
		}
	}
	return auth, nil
}

func authRateKey(namespace, value string) [32]byte {
	hasher := sha256.New()
	_, _ = io.WriteString(hasher, namespace)
	_, _ = hasher.Write([]byte{0})
	_, _ = io.WriteString(hasher, value)
	var sum [32]byte
	hasher.Sum(sum[:0])
	return sum
}

func (a *authenticator) rateLocked(namespace, value string, rate int, account bool) ([32]byte, bool) {
	now := a.now()
	// Sweep expired rate entries periodically or when at capacity rather than
	// scanning up to authStateLimit entries under a.mu on every Bind.
	if len(a.rates) >= authStateLimit || a.lastSweep.IsZero() || now.Sub(a.lastSweep) >= authRateSweepInterval {
		for key, state := range a.rates {
			if !state.active && !now.Before(state.expires) {
				delete(a.rates, key)
			}
		}
		a.lastSweep = now
	}
	key := authRateKey(namespace, value)
	state, exists := a.rates[key]
	if now.Before(state.next) || account && state.active || !exists && len(a.rates) >= authStateLimit {
		return key, false
	}
	a.rates[key] = authRate{next: now.Add(time.Second / time.Duration(rate)), expires: now.Add(authRateEntryTTL), active: account}
	return key, true
}

func (a *authenticator) admit(caller string) (func(), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.active >= a.policy.MaxConcurrent {
		a.stats.rejected.Add(1)
		return nil, false
	}
	if _, ok := a.rateLocked("caller", caller, a.policy.CallerRatePerSecond, false); !ok {
		a.stats.rejected.Add(1)
		return nil, false
	}
	a.active++
	a.stats.started.Add(1)
	var once sync.Once
	return func() {
		once.Do(func() { a.mu.Lock(); a.active--; a.mu.Unlock() })
	}, true
}

func (a *authenticator) account(identity string) (func(), bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	key, ok := a.rateLocked("account", identity, a.policy.AccountRatePerSecond, true)
	if !ok {
		a.stats.rejected.Add(1)
		return nil, false
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			a.mu.Lock()
			if state, exists := a.rates[key]; exists {
				state.active = false
				a.rates[key] = state
			}
			a.mu.Unlock()
		})
	}, true
}

type authVotes struct {
	selected, completed, negatives int
}

func (v authVotes) decision(expired bool) (uint16, bool) {
	if v.selected == 0 {
		return ldapResultUnavail, true
	}
	if v.negatives == v.selected {
		return ldapResultInvalidCrd, true
	}
	if expired || v.completed == v.selected {
		if v.negatives > v.selected/2 {
			return ldapResultInvalidCrd, true
		}
		return ldapResultUnavail, true
	}
	return 0, false
}

type bindReply struct {
	session readSession
	err     error
	at      time.Time
}

type bindDecision struct {
	user            *authorization
	code            uint16
	cleanup         <-chan struct{}
	outageOnly      bool
	source          string
	accountAdmitted bool
}

func (b *Backend) authenticateLive(ctx context.Context, a *authenticator, name string, password []byte, release func(), hooks *credentialHooks) bindDecision {
	failure := func(code uint16) bindDecision {
		clear(password)
		release()
		done := make(chan struct{})
		close(done)
		return bindDecision{code: code, cleanup: done}
	}
	identity, dn, err := b.resolveIdentity(ctx, name)
	if err != nil {
		return a.identityResolutionFailure(err, password, hooks, failure)
	}
	if identity == "" || dn == "" || ctx.Err() != nil {
		a.stats.unavailable.Add(1)
		return failure(ldapResultUnavail)
	}
	accountRelease, ok := a.account(identity)
	if !ok {
		return failure(ldapResultBusy)
	}
	limit := a.policy.MaxDCs
	if a.policy.Mode == authModeSingleDC {
		limit = 1
	}
	candidates, excluded, err := b.bindCandidates(ctx, limit)
	if excluded > 0 {
		a.stats.excluded.Add(uint64(excluded))
	}
	usable := eligibleBindWarning(err, len(candidates))
	if hooks != nil && err != nil && !credentialOutage(err) && !errors.Is(err, context.Canceled) {
		hooks.store.observe(identity, password, true)
		hooks.insert = false
	}
	if err != nil && !usable || ctx.Err() != nil {
		accountRelease()
		a.stats.unavailable.Add(1)
		decision := failure(ldapResultUnavail)
		decision.outageOnly = credentialOutage(err)
		decision.accountAdmitted = true
		return decision
	}
	refreshCredentialHooks(hooks)
	decision := a.raceWithHooks(ctx, identity, dn, password, candidates, func() { accountRelease(); release() }, hooks)
	if err != nil && !credentialOutage(err) {
		decision.outageOnly = false
	}
	decision.accountAdmitted = true
	return decision
}

func (a *authenticator) identityResolutionFailure(err error, password []byte, hooks *credentialHooks, failure func(uint16) bindDecision) bindDecision {
	if hooks != nil && hooks.previous != nil && !credentialOutage(err) && !errors.Is(err, context.Canceled) {
		hooks.store.observe(hooks.previous.identity, password, !credentialRejection(err) || credentialReason(err) >= credReasonPolicyRestriction)
	}
	if credentialRejection(err) {
		a.stats.negatives.Add(1)
		return failure(ldapResultInvalidCrd)
	}
	a.stats.unavailable.Add(1)
	decision := failure(ldapResultUnavail)
	decision.outageOnly = credentialOutage(err)
	return decision
}

func eligibleBindWarning(err error, candidateCount int) bool {
	warning, ok := err.(interface{ EligibleBindCandidates() bool })
	return ok && warning.EligibleBindCandidates() && candidateCount != 0
}

func refreshCredentialHooks(hooks *credentialHooks) {
	if hooks == nil {
		return
	}
	if generation := hooks.backend.credentialGeneration(); generation != hooks.generation {
		hooks.generation = generation
		hooks.revision = hooks.store.revisionFor(generation)
	}
}

func credentialRejection(err error) bool {
	// A caller-supplied cancellation cause is not a DC rejection.
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	// AD reports bad password, unknown account, lockout, disabled and expired
	// account/password policy as result 49. Other LDAP codes are operational.
	return ldap.IsErrorWithCode(err, ldap.LDAPResultInvalidCredentials)
}

const (
	credReasonUnknown = iota
	credReasonUserNotFound
	credReasonInvalidCredentials
	credReasonPolicyRestriction
	credReasonPasswordExpired
	credReasonAccountDisabled
	credReasonAccountExpired
	credReasonMustResetPassword
	credReasonAccountLocked
)

func credentialReason(err error) int {
	var failure *ldap.Error
	if !errors.As(err, &failure) || failure.Err == nil {
		return credReasonUnknown
	}
	message := failure.Err.Error()
	if len(message) > maxBaseDNLen {
		return credReasonUnknown
	}
	parts := strings.FieldsFunc(strings.ToLower(message), func(r rune) bool { return r == ' ' || r == ',' || r == ':' || r == '\t' })
	for index, part := range parts {
		if part != "data" || index+1 == len(parts) {
			continue
		}
		switch parts[index+1] {
		case "525":
			return credReasonUserNotFound
		case "52e":
			return credReasonInvalidCredentials
		case "530", "531":
			return credReasonPolicyRestriction
		case "532":
			return credReasonPasswordExpired
		case "533":
			return credReasonAccountDisabled
		case "701":
			return credReasonAccountExpired
		case "773":
			return credReasonMustResetPassword
		case "775":
			return credReasonAccountLocked
		}
	}
	return credReasonUnknown
}

func (a *authenticator) raceWithHooks(ctx context.Context, identity, dn string, password []byte, candidates []bindCandidate, release func(), hooks *credentialHooks) bindDecision {
	selected := a.selectBindCandidates(candidates)
	worker, cancel := context.WithCancel(ctx)
	replies := make(chan bindReply, len(selected))
	for _, candidate := range selected {
		go func() {
			replies <- a.safeAttemptBind(worker, identity, dn, password, candidate, hooks)
		}()
	}
	race := bindRace{votes: authVotes{selected: len(selected)}, outageOnly: len(selected) != 0}
	code := a.collectBindReplies(ctx, replies, &race)
	cancel()
	winner := race.winner
	var user *authorization
	if code == 0 && winner != nil {
		user = &authorization{identity: identity, sessions: []readSession{winner}}
		user.credential = hooks.cacheWinningBind(ctx, identity, dn, password)
	}
	done := make(chan struct{})
	go a.finishBindRace(replies, race, password, release, done)
	if ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		if winner != nil {
			closeReadSessionSafe(a.logger, winner)
		}
		code = ldapResultUnavail
	}
	switch code {
	case 0:
		a.stats.successes.Add(1)
		return bindDecision{user: user, code: 0, cleanup: done, source: "live"}
	case ldapResultInvalidCrd:
		a.stats.negatives.Add(1)
	default:
		a.stats.unavailable.Add(1)
	}
	return bindDecision{code: code, cleanup: done, outageOnly: race.outageOnly}
}

//nolint:nonamedreturns // Guarantee a reply is sent even if a bind candidate callback panics.
func (a *authenticator) safeAttemptBind(ctx context.Context, identity, dn string, password []byte, candidate bindCandidate, hooks *credentialHooks) (reply bindReply) {
	defer func() {
		if recovered := recover(); recovered != nil {
			a.logger.Errorf("[LDAP-AUTH] recovered panic in bind candidate %s: %v", candidate.dc, recovered)
			reply = bindReply{err: fmt.Errorf("bind candidate %s panicked: %v", candidate.dc, recovered), at: time.Now()}
		}
	}()
	return a.attemptBind(ctx, identity, dn, password, candidate, hooks)
}

func closeReadSessionSafe(appLogger *logging.Logger, session readSession) {
	if session == nil {
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			appLogger.Errorf("[LDAP-AUTH] recovered panic closing LDAP read session: %v", recovered)
		}
	}()
	session.Close()
}

func (a *authenticator) selectBindCandidates(candidates []bindCandidate) []bindCandidate {
	limit := a.policy.MaxDCs
	if a.policy.Mode == authModeSingleDC {
		limit = 1
	}
	selected := make([]bindCandidate, 0, limit)
	seen := make(map[string]bool)
	for _, candidate := range candidates {
		dc := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(candidate.dc)), ".")
		id := candidate.id
		if id == "" {
			id = dc
		}
		if dc == "" || seen[id] || seen["host:"+dc] || candidate.bind == nil || len(selected) == limit {
			a.stats.excluded.Add(1)
			continue
		}
		seen[id], seen["host:"+dc] = true, true
		candidate.dc = dc
		selected = append(selected, candidate)
	}
	a.stats.selected.Add(uint64(len(selected)))
	return selected
}

func (a *authenticator) attemptBind(ctx context.Context, identity, dn string, password []byte, candidate bindCandidate, hooks *credentialHooks) bindReply {
	a.stats.attempts.Add(1)
	session, err := candidate.bind(ctx, identity, dn, password)
	if err == nil && (session == nil || session.IsMachine() || !session.Current() || session.Identity() != identity ||
		!strings.EqualFold(strings.TrimSuffix(session.DC(), "."), candidate.dc)) {
		err = errors.New("invalid authenticated winning session")
	}
	if hooks != nil && err != nil && !credentialOutage(err) && !errors.Is(err, context.Canceled) {
		hooks.store.observe(identity, password, !credentialRejection(err) || credentialReason(err) >= credReasonPolicyRestriction)
	}
	return bindReply{session, err, time.Now()}
}

type bindRace struct {
	votes      authVotes
	winner     readSession
	discarded  []readSession
	outageOnly bool
}

func (a *authenticator) collectBindReplies(ctx context.Context, replies <-chan bindReply, race *bindRace) uint16 {
	deadline, hasDeadline := ctx.Deadline()
	accept := func(reply bindReply) { a.acceptBindReply(ctx, race, reply, !hasDeadline || reply.at.Before(deadline)) }
	for {
		if verdict, done := race.votes.decision(false); done {
			return verdict
		}
		select {
		case reply := <-replies:
			accept(reply)
		case <-ctx.Done():
			drainBindReplies(replies, race, accept)
			if race.winner != nil {
				return 0
			}
			code, _ := race.votes.decision(true)
			return code
		}
		if race.winner != nil {
			return 0
		}
	}
}

func drainBindReplies(replies <-chan bindReply, race *bindRace, accept func(bindReply)) {
	// Consume already completed observations before the deadline verdict.
	for race.votes.completed < race.votes.selected {
		select {
		case reply := <-replies:
			accept(reply)
		default:
			return
		}
	}
}

func (a *authenticator) acceptBindReply(ctx context.Context, race *bindRace, reply bindReply, timely bool) {
	race.votes.completed++
	if reply.err == nil || !credentialOutage(reply.err) && !errors.Is(reply.err, context.Canceled) {
		race.outageOnly = false
	}
	if (ctx.Err() == nil || errors.Is(ctx.Err(), context.DeadlineExceeded)) && timely && reply.err == nil && race.winner == nil {
		race.winner = reply.session
		return
	}
	if reply.session != nil {
		race.discarded = append(race.discarded, reply.session)
	}
	if timely && credentialRejection(reply.err) {
		race.votes.negatives++
		a.stats.reasons[credentialReason(reply.err)].Add(1)
	}
}

func (a *authenticator) finishBindRace(replies <-chan bindReply, race bindRace, password []byte, release func(), done chan<- struct{}) {
	// LIFO defer order wipes password and releases admission before signaling done.
	defer close(done)
	defer release()
	defer clear(password)
	timer := time.AfterFunc(time.Second, func() {
		a.stats.cleanupFailures.Add(1)
		a.logger.Warnf("[LDAP-AUTH] loser cleanup exceeded one second; admission remains reserved")
	})
	defer timer.Stop()
	for _, session := range race.discarded {
		closeReadSessionSafe(a.logger, session)
	}
	for range race.votes.selected - race.votes.completed {
		reply := <-replies
		closeReadSessionSafe(a.logger, reply.session)
	}
}

func (hooks *credentialHooks) cacheWinningBind(ctx context.Context, identity, dn string, password []byte) *credentialAuthority {
	if hooks == nil || !hooks.insert || (ctx.Err() != nil && !errors.Is(ctx.Err(), context.DeadlineExceeded)) ||
		hooks.backend.credentialGeneration() != hooks.generation {
		return nil
	}
	pool := ""
	if hooks.backend.cacheGeneration != nil {
		pool = hooks.backend.cacheGeneration()
	}
	match, ok := hooks.store.put(identity, dn, hooks.name, pool, password, hooks.generation, hooks.revision)
	if !ok {
		return nil
	}
	return &credentialAuthority{match: match, store: hooks.store, backend: hooks.backend}
}
