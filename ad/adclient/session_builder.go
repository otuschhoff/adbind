package adclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/kerberos"
	kdcdiscovery "github.com/otuschhoff/adbind/ad/kerberos/discovery"
)

const (
	defaultMaxPasswordAttempts = 3
	sessionCleanupTimeout      = 5 * time.Second
)

// SessionAuthSource selects how [OpenSession] acquires Kerberos credentials.
type SessionAuthSource string

const (
	// SessionAuthAuto tries keytab (when configured), then FILE ccache, then
	// password / interactive prompt (when configured).
	SessionAuthAuto SessionAuthSource = "auto"
	// SessionAuthKeytab requires keytab authentication.
	SessionAuthKeytab SessionAuthSource = "keytab"
	// SessionAuthCCache requires FILE credential cache authentication.
	SessionAuthCCache SessionAuthSource = "ccache"
	// SessionAuthPassword requires password (static or interactive prompt)
	// authentication.
	SessionAuthPassword SessionAuthSource = "password"
)

// SessionAttempt records one authentication source attempt and its redacted
// error (nil on success).
type SessionAttempt struct {
	Source SessionAuthSource
	Err    error
}

// SessionEvidence reports nonsecret structured details about how [OpenSession]
// authenticated, which controller was verified, and whether a password TGT was
// persisted.
type SessionEvidence struct {
	Source               SessionAuthSource
	Principal            string
	Realm                string
	ControllerFQDN       string
	DefaultNamingContext string
	Attempts             []SessionAttempt
	TGTPersisted         bool
	TGTPersistResult     kerberos.CCacheWriteResult
	Warnings             []string
}

// SessionOptions configures [OpenSession].
type SessionOptions struct {
	// AD builds an owned topology/DNS Client via [NewAD] when Owner is nil.
	AD ADOptions
	// Owner optionally supplies an already-constructed topology/DNS Client.
	// When non-nil, OpenSession borrows Owner and Session.Close does not close it.
	Owner *Client
	// AuthSource selects auto (default), keytab, ccache, or password.
	AuthSource SessionAuthSource
	// KeytabPath configures keytab authentication when non-empty.
	KeytabPath string
	// Principal configures the Kerberos principal for keytab or password auth.
	Principal string
	// CCachePath optionally overrides the FILE ccache destination for reading
	// and/or TGT persistence.
	CCachePath string
	// Password supplies a static password for password auth. Callers remain
	// responsible for zeroing their own slice after OpenSession returns.
	Password []byte
	// PasswordPrompt optionally prompts interactively for a principal and
	// password (for example, wrapping github.com/otuschhoff/adbind/ad/kerberos/prompt.Password).
	// OpenSession zeroes every password slice returned by PasswordPrompt.
	PasswordPrompt func(ctx context.Context, attempt, maxAttempts int) (principal string, password []byte, err error)
	// MaxPasswordAttempts bounds interactive password retries (default 3 when
	// PasswordPrompt is set, 1 for static Password).
	MaxPasswordAttempts int
	// PersistTGT requests persisting a password-acquired TGT via
	// [kerberos.Lease.SaveTGTWithPolicy]. Persistence failures are recorded as
	// redacted warnings in SessionEvidence without failing the session.
	PersistTGT bool
	// CCacheWritePolicy configures how PersistTGT writes the FILE cache
	// (defaults to kerberos.CCacheCreateOrMerge when zero).
	CCacheWritePolicy kerberos.CCacheWritePolicy
	// ExpectedRealm, when non-empty, requires the acquired credential realm to
	// match case-insensitively.
	ExpectedRealm string
	// ExpectedPrincipal, when non-empty, requires the acquired principal to
	// match case-insensitively.
	ExpectedPrincipal string
	// ExpectedBaseDN, when non-empty, is passed to ConnectPinned for RootDSE
	// defaultNamingContext verification.
	ExpectedBaseDN string
	// Connect configures [Client.ConnectPinned].
	Connect ConnectPinnedOptions
	// KDCProvider optionally overrides KDC discovery for credential acquisition.
	KDCProvider kerberos.KDCProvider
	// KDCDialContext optionally overrides the dialer used for KDC exchanges.
	KDCDialContext func(context.Context, string, string) (net.Conn, error)
}

// Session owns an authenticated, RootDSE-verified pinned AD session and its
// credential lease lifecycle. Close must be called when done.
type Session struct {
	mu           sync.Mutex
	closed       bool
	owner        *Client
	ownsOwner    bool
	pinned       *Client
	pinnedEP     Endpoint
	pinnedMeta   directory.RootDSEMetadata
	creds        *kerberos.Credentials
	lease        *kerberos.Lease
	revokeLease  context.CancelFunc
	auth         *FixedLeaseAuthenticator
	evidence     SessionEvidence
	expectedBase string
}

// OpenSession builds (or borrows) an AD client, acquires Kerberos credentials
// according to opts.AuthSource, verifies realm/principal identity, connects
// and verifies an initial pinned DC via [Client.ConnectPinned], and optionally
// persists password-acquired TGTs via [kerberos.Lease.SaveTGTWithPolicy].
func OpenSession(ctx context.Context, opts SessionOptions) (*Session, error) {
	if ctx == nil {
		return nil, errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start open session: %w", err)
	}
	source, err := normalizeSessionAuthSource(opts.AuthSource)
	if err != nil {
		return nil, err
	}
	owner, ownsOwner, err := resolveSessionOwner(opts)
	if err != nil {
		return nil, err
	}

	cleanupOwner := func(cause error) error {
		if !ownsOwner {
			return cause
		}
		cCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCleanupTimeout)
		defer cancel()
		return errors.Join(cause, owner.Close(cCtx))
	}

	acquired, err := acquireSessionCredentials(ctx, owner, source, opts)
	if err != nil {
		return nil, cleanupOwner(err)
	}
	sess, err := finalizeSession(ctx, owner, ownsOwner, acquired, opts)
	if err != nil {
		return nil, errors.Join(err, acquired.close(ctx), cleanupOwner(nil))
	}
	return sess, nil
}

// Pinned returns the verified read-only pinned DC client.
func (s *Session) Pinned() *Client {
	if s == nil {
		return nil
	}
	return s.pinned
}

// Owner returns the topology/DNS owner client.
func (s *Session) Owner() *Client {
	if s == nil {
		return nil
	}
	return s.owner
}

// Authenticator returns the fixed-lease authenticator bound to the session's
// Kerberos lease.
func (s *Session) Authenticator() *FixedLeaseAuthenticator {
	if s == nil {
		return nil
	}
	return s.auth
}

// Evidence returns a caller-owned copy of the session's redacted evidence.
func (s *Session) Evidence() SessionEvidence {
	if s == nil {
		return SessionEvidence{}
	}
	ev := s.evidence
	ev.Attempts = slices.Clone(ev.Attempts)
	ev.Warnings = slices.Clone(ev.Warnings)
	return ev
}

// OpenWritablePin opens a separate verified pinned client targeting the
// session's verified controller with EnableMutations: true. Callers own closing
// the returned client before closing the Session.
func (s *Session) OpenWritablePin(ctx context.Context, readProfile *ReadProfile) (*Client, error) {
	if s == nil {
		return nil, ErrClosed
	}
	if ctx == nil {
		return nil, errNilOperationContext
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}
	writable, _, err := s.owner.PinEndpoint(ctx, s.pinnedEP, s.auth, PinEndpointOptions{
		ReadProfile:     readProfile,
		EnableMutations: true,
		ExpectedBaseDN:  s.expectedBase,
	})
	if err != nil {
		return nil, fmt.Errorf("open writable pin for %s: %w", s.pinnedEP.Address(), err)
	}
	return writable, nil
}

// ClientFor returns a verified client suitable for either read-only dry-run
// inspection (dryRun == true, returning s.Pinned() and a no-op cleanup) or
// mutations (dryRun == false, calling s.OpenWritablePin and returning a
// cleanup function that closes only the writable client).
func (s *Session) ClientFor(
	ctx context.Context,
	dryRun bool,
	writeProfile *ReadProfile,
) (*Client, func(context.Context) error, error) {
	if s == nil {
		return nil, nil, ErrClosed
	}
	if ctx == nil {
		return nil, nil, errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("select session client: %w", err)
	}
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		return nil, nil, ErrClosed
	}
	if dryRun {
		return s.pinned, func(context.Context) error { return nil }, nil
	}
	writable, err := s.OpenWritablePin(ctx, writeProfile)
	if err != nil {
		return nil, nil, err
	}
	return writable, writable.Close, nil
}

// Close closes the pinned client, revokes the fixed-lease validity context,
// releases the Kerberos lease and credential owner, and closes Owner if it was
// created by [OpenSession]. Close is idempotent.
func (s *Session) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	s.mu.Unlock()

	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), sessionCleanupTimeout)
		defer cancel()
	}
	var errs []error
	if s.pinned != nil {
		errs = append(errs, s.pinned.Close(ctx))
	}
	if s.revokeLease != nil {
		s.revokeLease()
	}
	if s.lease != nil {
		s.lease.Release()
	}
	if s.creds != nil {
		errs = append(errs, s.creds.Close(ctx))
	}
	if s.ownsOwner && s.owner != nil {
		errs = append(errs, s.owner.Close(ctx))
	}
	return errors.Join(errs...)
}

type acquiredSessionCreds struct {
	source   SessionAuthSource
	creds    *kerberos.Credentials
	lease    *kerberos.Lease
	attempts []SessionAttempt
}

func (a *acquiredSessionCreds) close(ctx context.Context) error {
	if a == nil {
		return nil
	}
	if a.lease != nil {
		a.lease.Release()
	}
	if a.creds != nil {
		cCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCleanupTimeout)
		defer cancel()
		if err := a.creds.Close(cCtx); err != nil {
			return fmt.Errorf("close session credentials: %w", err)
		}
	}
	return nil
}

func normalizeSessionAuthSource(src SessionAuthSource) (SessionAuthSource, error) {
	switch src {
	case "", SessionAuthAuto:
		return SessionAuthAuto, nil
	case SessionAuthKeytab, SessionAuthCCache, SessionAuthPassword:
		return src, nil
	default:
		return "", fmt.Errorf("unsupported session auth source %q", src)
	}
}

func resolveSessionOwner(opts SessionOptions) (*Client, bool, error) {
	if opts.Owner != nil {
		return opts.Owner, false, nil
	}
	owner, err := NewAD(opts.AD)
	if err != nil {
		return nil, false, fmt.Errorf("create AD owner client: %w", err)
	}
	return owner, true, nil
}

func sessionRealm(owner *Client, opts SessionOptions) string {
	for _, candidate := range []string{
		opts.ExpectedRealm,
		opts.AD.Credentials.Realm,
		owner.options.Realm,
		opts.AD.DNS.Domain,
	} {
		if r := strings.ToUpper(strings.TrimSpace(candidate)); r != "" {
			return r
		}
	}
	return ""
}

func sessionKDCProvider(owner *Client, realm string, opts SessionOptions) (kerberos.KDCProvider, error) { //nolint:ireturn // Returns KDCProvider interface from options or discovery.
	if opts.KDCProvider != nil {
		return opts.KDCProvider, nil
	}
	if opts.AD.Credentials.KDCProvider != nil {
		return opts.AD.Credentials.KDCProvider, nil
	}
	if owner.options.Locator != nil {
		return kdcdiscovery.New(owner.options.Locator, realm, owner.options.Hooks) //nolint:wrapcheck // Preserve discovery provider error.
	}
	return nil, errors.New("session requires a KDCProvider or locator-backed Owner")
}

func acquireSessionCredentials(
	ctx context.Context,
	owner *Client,
	source SessionAuthSource,
	opts SessionOptions,
) (*acquiredSessionCreds, error) {
	realm := sessionRealm(owner, opts)
	if realm == "" {
		return nil, errors.New("session requires a Kerberos realm (ExpectedRealm, AD.Credentials.Realm, or AD.DNS.Domain)")
	}
	kdcProvider, err := sessionKDCProvider(owner, realm, opts)
	if err != nil {
		return nil, err
	}
	switch source {
	case SessionAuthKeytab:
		return acquireExplicitSource(ctx, owner, realm, kdcProvider, SessionAuthKeytab, opts)
	case SessionAuthCCache:
		return acquireExplicitSource(ctx, owner, realm, kdcProvider, SessionAuthCCache, opts)
	case SessionAuthPassword:
		return acquirePasswordSource(ctx, owner, realm, kdcProvider, opts, nil)
	case SessionAuthAuto:
		return acquireAutoSource(ctx, owner, realm, kdcProvider, opts)
	default:
		return nil, fmt.Errorf("unsupported session auth source %q", source)
	}
}

func acquireAutoSource(
	ctx context.Context,
	owner *Client,
	realm string,
	kdcProvider kerberos.KDCProvider,
	opts SessionOptions,
) (*acquiredSessionCreds, error) {
	var attempts []SessionAttempt
	if strings.TrimSpace(opts.KeytabPath) != "" {
		res, err := tryAcquireKeytabOrCCache(ctx, owner, realm, kdcProvider, SessionAuthKeytab, opts)
		attempts = append(attempts, SessionAttempt{Source: SessionAuthKeytab, Err: err})
		if err == nil {
			res.attempts = attempts
			return res, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
		}
	}
	res, err := tryAcquireKeytabOrCCache(ctx, owner, realm, kdcProvider, SessionAuthCCache, opts)
	attempts = append(attempts, SessionAttempt{Source: SessionAuthCCache, Err: err})
	if err == nil {
		res.attempts = attempts
		return res, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
	}
	if len(opts.Password) > 0 || opts.PasswordPrompt != nil {
		return acquirePasswordSource(ctx, owner, realm, kdcProvider, opts, attempts)
	}
	return nil, formatSessionAuthFailure(attempts)
}

func acquireExplicitSource(
	ctx context.Context,
	owner *Client,
	realm string,
	kdcProvider kerberos.KDCProvider,
	source SessionAuthSource,
	opts SessionOptions,
) (*acquiredSessionCreds, error) {
	res, err := tryAcquireKeytabOrCCache(ctx, owner, realm, kdcProvider, source, opts)
	if err != nil {
		return nil, err
	}
	res.attempts = []SessionAttempt{{Source: source}}
	return res, nil
}

func sessionKDCDialContext(owner *Client, opts SessionOptions) func(context.Context, string, string) (net.Conn, error) {
	if opts.KDCDialContext != nil {
		return opts.KDCDialContext
	}
	if opts.AD.Credentials.DialContext != nil {
		return opts.AD.Credentials.DialContext
	}
	if opts.KDCProvider == nil {
		return owner.options.DialContext
	}
	return nil
}

func tryAcquireKeytabOrCCache(
	ctx context.Context,
	owner *Client,
	realm string,
	kdcProvider kerberos.KDCProvider,
	source SessionAuthSource,
	opts SessionOptions,
) (*acquiredSessionCreds, error) {
	kopts := kerberos.Options{
		Realm:       realm,
		Principal:   strings.TrimSpace(opts.Principal),
		KDCProvider: kdcProvider,
		DialContext: sessionKDCDialContext(owner, opts),
		Hooks:       owner.options.Hooks.WithComponent("kerberos"),
	}
	switch source {
	case SessionAuthKeytab:
		if strings.TrimSpace(opts.KeytabPath) == "" {
			return nil, errors.New("keytab path required for keytab auth")
		}
		kopts.Source = kerberos.SourceKeytab
		kopts.Keytab = opts.KeytabPath
	case SessionAuthCCache:
		kopts.Source = kerberos.SourceCCache
		kopts.CCache = opts.CCachePath
	case SessionAuthAuto, SessionAuthPassword:
		return nil, fmt.Errorf("unexpected credential source %q", source)
	default:
		return nil, fmt.Errorf("unexpected credential source %q", source)
	}
	return acquireFromKerberosOptions(ctx, source, kopts, opts)
}

func acquirePasswordSource(
	ctx context.Context,
	owner *Client,
	realm string,
	kdcProvider kerberos.KDCProvider,
	opts SessionOptions,
	attempts []SessionAttempt,
) (*acquiredSessionCreds, error) {
	maxAttempts := resolveMaxPasswordAttempts(opts)
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
		}
		res, promptErr, acqErr := runPasswordAttempt(ctx, attempt, maxAttempts, owner, realm, kdcProvider, opts)
		if promptErr != nil {
			return nil, fmt.Errorf("password prompt: %w", promptErr)
		}
		attempts = append(attempts, SessionAttempt{Source: SessionAuthPassword, Err: acqErr})
		if acqErr == nil && res != nil {
			res.attempts = attempts
			return res, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
		}
	}
	return nil, formatSessionAuthFailure(attempts)
}

func runPasswordAttempt(
	ctx context.Context,
	attempt, maxAttempts int,
	owner *Client,
	realm string,
	kdcProvider kerberos.KDCProvider,
	opts SessionOptions,
) (*acquiredSessionCreds, error, error) {
	principal, secret, ownedSecret, promptErr := obtainInteractiveAttempt(ctx, attempt, maxAttempts, opts)
	if ownedSecret {
		// Defer clear immediately so interactive passwords are always zeroed even
		// if a custom KDC dialer, provider, or hook panics during acquisition.
		defer clear(secret)
	}
	if promptErr != nil {
		return nil, promptErr, nil
	}
	res, acqErr := acquireOnePasswordAttempt(ctx, owner, realm, kdcProvider, principal, secret, opts)
	return res, nil, acqErr
}

func resolveMaxPasswordAttempts(opts SessionOptions) int {
	if opts.MaxPasswordAttempts > 0 {
		return opts.MaxPasswordAttempts
	}
	if opts.PasswordPrompt != nil {
		return defaultMaxPasswordAttempts
	}
	return 1
}

func obtainInteractiveAttempt(
	ctx context.Context,
	attempt, maxAttempts int,
	opts SessionOptions,
) (string, []byte, bool, error) {
	if opts.PasswordPrompt != nil {
		principal, secret, err := safePasswordPrompt(ctx, attempt, maxAttempts, opts.PasswordPrompt)
		if err != nil {
			clear(secret)
			return "", nil, false, err
		}
		if len(secret) == 0 {
			return "", nil, false, errors.New("empty password returned by prompt")
		}
		return strings.TrimSpace(principal), secret, true, nil
	}
	if len(opts.Password) == 0 {
		return "", nil, false, errors.New("password or PasswordPrompt required for password auth")
	}
	return strings.TrimSpace(opts.Principal), opts.Password, false, nil
}

//nolint:nonamedreturns // Named returns are required so deferred recover() can clear secret and return a panic error.
func safePasswordPrompt(
	ctx context.Context,
	attempt, maxAttempts int,
	prompt func(context.Context, int, int) (string, []byte, error),
) (principal string, secret []byte, err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			clear(secret)
			principal = ""
			secret = nil
			err = fmt.Errorf("password prompt panicked: %v", recovered)
		}
	}()
	return prompt(ctx, attempt, maxAttempts)
}

func acquireOnePasswordAttempt(
	ctx context.Context,
	owner *Client,
	realm string,
	kdcProvider kerberos.KDCProvider,
	principal string,
	secret []byte,
	opts SessionOptions,
) (*acquiredSessionCreds, error) {
	kopts := kerberos.Options{
		Source:      kerberos.SourcePassword,
		Realm:       realm,
		Principal:   principal,
		Password:    string(secret),
		KDCProvider: kdcProvider,
		DialContext: sessionKDCDialContext(owner, opts),
		Hooks:       owner.options.Hooks.WithComponent("kerberos"),
	}
	return acquireFromKerberosOptions(ctx, SessionAuthPassword, kopts, opts)
}

func acquireFromKerberosOptions(
	ctx context.Context,
	source SessionAuthSource,
	kopts kerberos.Options,
	opts SessionOptions,
) (*acquiredSessionCreds, error) {
	creds, err := kerberos.New(kopts)
	if err != nil {
		return nil, fmt.Errorf("configure %s credentials: %w", source, err)
	}
	lease, err := creds.Acquire(ctx)
	if err != nil {
		cCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCleanupTimeout)
		defer cancel()
		return nil, errors.Join(fmt.Errorf("acquire %s credentials: %w", source, err), creds.Close(cCtx))
	}
	if err := verifyLeaseIdentity(lease, opts.ExpectedRealm, opts.ExpectedPrincipal); err != nil {
		lease.Release()
		cCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCleanupTimeout)
		defer cancel()
		return nil, errors.Join(err, creds.Close(cCtx))
	}
	return &acquiredSessionCreds{source: source, creds: creds, lease: lease}, nil
}

func verifyLeaseIdentity(lease *kerberos.Lease, expectedRealm, expectedPrincipal string) error {
	id, err := lease.Identity()
	if err != nil {
		return fmt.Errorf("read lease identity: %w", err)
	}
	if expectedRealm != "" && !strings.EqualFold(id.Realm, strings.TrimSpace(expectedRealm)) {
		return fmt.Errorf("%w: credential realm %q does not match expected %q", ErrIdentityMismatch, id.Realm, expectedRealm)
	}
	if expectedPrincipal != "" && !strings.EqualFold(id.Principal, strings.TrimSpace(expectedPrincipal)) {
		return fmt.Errorf("%w: credential principal %q does not match expected %q", ErrIdentityMismatch, id.Principal, expectedPrincipal)
	}
	return nil
}

func finalizeSession(
	ctx context.Context,
	owner *Client,
	ownsOwner bool,
	acquired *acquiredSessionCreds,
	opts SessionOptions,
) (*Session, error) {
	validity, revoke := context.WithCancel(context.Background())
	auth, err := NewFixedLeaseAuthenticator(validity, acquired.lease)
	if err != nil {
		revoke()
		return nil, err
	}

	connectOpts := opts.Connect
	expectedBase := opts.ExpectedBaseDN
	if expectedBase == "" {
		expectedBase = connectOpts.ExpectedBaseDN
	}
	if expectedBase == "" {
		expectedBase = owner.options.BaseDN
	}
	connectOpts.ExpectedBaseDN = expectedBase

	pinned, meta, err := owner.ConnectPinned(ctx, auth, connectOpts)
	if err != nil {
		revoke()
		return nil, fmt.Errorf("connect pinned controller: %w", err)
	}
	pinnedEP, _ := pinned.PinnedEndpoint()

	id := auth.Identity()
	evidence := SessionEvidence{
		Source:               acquired.source,
		Principal:            id.Principal,
		Realm:                id.Realm,
		ControllerFQDN:       meta.DNSHostName,
		DefaultNamingContext: meta.DefaultNamingContext,
		Attempts:             acquired.attempts,
	}
	if opts.PersistTGT && acquired.source == SessionAuthPassword {
		persistSessionTGT(ctx, acquired.lease, opts, &evidence)
	}

	return &Session{
		owner:        owner,
		ownsOwner:    ownsOwner,
		pinned:       pinned,
		pinnedEP:     pinnedEP,
		pinnedMeta:   meta,
		creds:        acquired.creds,
		lease:        acquired.lease,
		revokeLease:  revoke,
		auth:         auth,
		evidence:     evidence,
		expectedBase: expectedBase,
	}, nil
}

func persistSessionTGT(ctx context.Context, lease *kerberos.Lease, opts SessionOptions, evidence *SessionEvidence) {
	dest, err := kerberos.ResolveFileCCache(opts.CCachePath)
	if err != nil {
		evidence.Warnings = append(evidence.Warnings, "TGT persistence skipped: ccache destination unavailable")
		return
	}
	policy := opts.CCacheWritePolicy
	if policy == kerberos.CCacheCreateOnly {
		policy = kerberos.CCacheCreateOrMerge
	}
	res, err := lease.SaveTGTWithPolicy(ctx, dest, policy)
	if err != nil {
		evidence.Warnings = append(evidence.Warnings, "TGT persistence failed: "+err.Error())
		return
	}
	evidence.TGTPersisted = true
	evidence.TGTPersistResult = res
}

func formatSessionAuthFailure(attempts []SessionAttempt) error {
	if len(attempts) == 0 {
		return errors.New("no authentication source configured")
	}
	errs := make([]error, 0, len(attempts))
	for _, a := range attempts {
		if a.Err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", a.Source, a.Err))
		}
	}
	return fmt.Errorf("session authentication failed: %w", errors.Join(errs...))
}
