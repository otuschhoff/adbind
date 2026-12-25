package reconfigure

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapproxy"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/stats"
)

var (
	// ErrClosed reports that the reconfiguration owner has shut down.
	ErrClosed = errors.New("reconfiguration owner is closed")
	// ErrChanged reports that inputs changed while a generation was being prepared.
	ErrChanged = errors.New("configuration or topology changed during preparation")
	// ErrCapacity reports that retired generations remain borrowed during shutdown.
	ErrCapacity = errors.New("retired configuration generations are still borrowed")
)

// Snapshot captures validated configuration identity for a prepared generation.
type Snapshot struct {
	Config             *config.Config
	Fingerprint        [32]byte
	RestartFingerprint [32]byte
}

// Source reads and fingerprints a candidate runtime configuration.
type Source func(context.Context) (Snapshot, error)

// Candidate contains the independently owned resources of one generation.
type Candidate struct {
	Handler     server.RequestHandler
	Queries     *identityquery.Service
	ForwardDNS  func(context.Context, []byte) ([]byte, error)
	ForwardKRB  func(context.Context, []byte, string) ([]byte, string, string, error)
	Commit      func(context.Context) error
	Close       func() error
	Ready       func() bool
	LDAP        *ldapproxy.Server
	ProxyHealth func() ([]dcrouter.HealthSnapshot, *ldapproxy.Metrics)
	Retire      func()
	MachineRead automount.BorrowSession
}

// Prepare constructs an unpublished generation from validated configuration.
type Prepare func(context.Context, *config.Config) (Candidate, error)

// Status summarizes reconfiguration progress and lifecycle state.
type Status struct {
	Generation uint64
	Retired    int
	Preparing  bool
	LastError  string
	Closed     bool
}

type generation struct {
	candidate Candidate
	snapshot  Snapshot
	refs      int
	retired   bool
	revision  uint64
	disposing bool
	disposed  chan struct{}
	closeErr  error
	context   context.Context
	cancel    context.CancelFunc
}

// Manager serializes publication and retires borrowed configuration generations.
type Manager struct {
	mu                sync.Mutex
	gate              chan struct{}
	ready             chan struct{}
	changed           chan struct{}
	generationChanged chan struct{}
	lifecycle         context.Context
	cancel            context.CancelFunc
	prepare           Prepare
	requestCounters   *stats.RequestCounters
	current           *generation
	retired           map[*generation]bool
	status            Status
	closed            bool
	failedFingerprint [32]byte
	retryAt           time.Time
	failedAttempts    int
	commitBlocked     bool
	lastFailure       error
	closeError        error
	proxy             bool
	linux             bool
}

// Option configures a reconfiguration manager before it starts.
type Option func(*Manager)

// WithRequestCounters records requests in the runtime's counter set across reloads.
func WithRequestCounters(counters *stats.RequestCounters) Option {
	return func(manager *Manager) {
		manager.requestCounters = counters
	}
}

// New creates a reconfiguration manager using prepare to build generations.
func New(prepare Prepare, options ...Option) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	manager := &Manager{gate: make(chan struct{}, 1), ready: make(chan struct{}), changed: make(chan struct{}), generationChanged: make(chan struct{}), lifecycle: ctx, cancel: cancel, prepare: prepare, retired: make(map[*generation]bool)}
	for _, option := range options {
		if option != nil {
			option(manager)
		}
	}
	return manager
}

// NewProxy opts into proxy-only generation ownership, without a winbind handler
// or Linux host mutations. Process entry points still enforce the host profile.
func NewProxy(prepare Prepare, options ...Option) *Manager {
	manager := New(prepare, options...)
	manager.proxy = true
	return manager
}

// NewLinux owns the independently enabled winbind and proxy surfaces.
func NewLinux(prepare Prepare, options ...Option) *Manager {
	manager := NewProxy(prepare, options...)
	manager.linux = true
	return manager
}

// Status returns a consistent snapshot of manager state.
func (manager *Manager) Status() Status {
	if manager == nil {
		return Status{Closed: true}
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	status := manager.status
	status.Retired = len(manager.retired)
	status.Closed = manager.closed
	return status
}

// Ready reports whether the current generation is available and healthy.
func (manager *Manager) Ready() bool {
	if manager == nil {
		return false
	}
	manager.mu.Lock()
	if manager.closed || manager.current == nil {
		manager.mu.Unlock()
		return false
	}
	check := manager.current.candidate.Ready
	manager.mu.Unlock()
	return check == nil || check()
}

func (manager *Manager) notifyLocked() {
	if !manager.closed {
		return
	}
	close(manager.changed)
	manager.changed = make(chan struct{})
}

const (
	reloadInitialBackoff  = 30 * time.Second
	reloadMaxBackoff      = 5 * time.Minute
	reloadTotalTimeout    = 20 * time.Second
	maxRetiredGenerations = 2
	defaultRequestTimeout = 5 * time.Second
	acquireRetryInterval  = 5 * time.Millisecond
	reloadPollInterval    = 2 * time.Second
)

func (manager *Manager) recordReloadFailureLocked(fingerprint [32]byte, commitFailed bool, err error) {
	if manager.failedFingerprint != fingerprint {
		manager.failedAttempts = 0
	}
	manager.failedFingerprint = fingerprint
	manager.failedAttempts++
	delay := reloadInitialBackoff
	for index := 1; index < manager.failedAttempts && delay < reloadMaxBackoff; index++ {
		delay *= 2
	}
	if delay > reloadMaxBackoff {
		delay = reloadMaxBackoff
	}
	failureKind := dcrouter.ClassifyError(err)
	semanticFailure := failureKind == dcrouter.FailureCredentials || failureKind == dcrouter.FailureAuthorization
	manager.retryAt, manager.commitBlocked, manager.lastFailure = time.Now().Add(delay), commitFailed || semanticFailure, err
}

// Reload validates, prepares, and atomically publishes changed configuration.
func (manager *Manager) Reload(ctx context.Context, source Source, force bool) (err error) {
	if manager == nil || manager.lifecycle == nil {
		return ErrClosed
	}
	if ctx == nil || source == nil || manager.prepare == nil {
		return errors.New("reload requires context, source and resource factory")
	}
	ctx, cancel := context.WithTimeout(ctx, reloadTotalTimeout)
	defer cancel()
	stop := context.AfterFunc(manager.lifecycle, cancel)
	defer stop()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("wait for reload gate: %w", ctxErr)
	}
	select {
	case manager.gate <- struct{}{}:
		defer func() { <-manager.gate }()
	case <-ctx.Done():
		return fmt.Errorf("wait for reload gate: %w", ctx.Err())
	}
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return ErrClosed
	}
	manager.status.Preparing = true
	manager.mu.Unlock()
	var attempted *Snapshot
	commitFailed := false
	defer func() { manager.finishReload(attempted, commitFailed, err) }()
	snapshot, err := manager.readReloadSnapshot(ctx, source)
	if err != nil {
		return err
	}
	current, capacity, previousFailure := manager.reloadState(snapshot.Fingerprint, force)
	if previousFailure != nil {
		return previousFailure
	}
	attempted = &snapshot
	unchanged, err := manager.checkReplacement(current, snapshot, force)
	if unchanged || err != nil {
		return err
	}
	if !capacity {
		return ErrCapacity
	}
	commitFailed, err = manager.prepareAndPublishReload(ctx, source, snapshot)
	return err
}

func (manager *Manager) prepareAndPublishReload(ctx context.Context, source Source, snapshot Snapshot) (_ bool, err error) {
	candidate, err := manager.prepare(ctx, snapshot.Config.Snapshot())
	owned := true
	defer func() {
		if owned {
			err = manager.discardCandidate(ctx, candidate, err)
		}
	}()
	if err != nil {
		return false, err
	}
	if validationErr := manager.checkPreparedCandidate(snapshot.Config, candidate); validationErr != nil {
		return false, validationErr
	}
	if verifyErr := verifyReloadSnapshot(ctx, source, snapshot); verifyErr != nil {
		return false, verifyErr
	}
	return manager.publishReload(ctx, snapshot, candidate, &owned)
}

func verifyReloadSnapshot(ctx context.Context, source Source, snapshot Snapshot) error {
	latest, err := source(ctx)
	if err != nil {
		return err
	}
	if latest.Fingerprint != snapshot.Fingerprint || latest.RestartFingerprint != snapshot.RestartFingerprint {
		return ErrChanged
	}
	return nil
}

func (manager *Manager) readReloadSnapshot(ctx context.Context, source Source) (Snapshot, error) {
	snapshot, err := source(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	snapshot.Config = snapshot.Config.Snapshot()
	if snapshot.Config == nil {
		return Snapshot{}, errors.New("source returned no configuration")
	}
	if err := manager.validateReloadProfile(snapshot.Config); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}

func (manager *Manager) reloadState(fingerprint [32]byte, force bool) (*generation, bool, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	current := manager.current
	capacity := len(manager.retired) < maxRetiredGenerations
	if !force && fingerprint == manager.failedFingerprint && manager.lastFailure != nil && (manager.commitBlocked || time.Now().Before(manager.retryAt)) {
		return current, capacity, manager.lastFailure
	}
	return current, capacity, nil
}

func (manager *Manager) finishReload(attempted *Snapshot, commitFailed bool, err error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.status.Preparing = false
	if err != nil {
		manager.status.LastError = err.Error()
		if attempted != nil {
			manager.recordReloadFailureLocked(attempted.Fingerprint, commitFailed, err)
		}
	} else {
		manager.status.LastError = ""
		manager.failedAttempts, manager.commitBlocked, manager.lastFailure = 0, false, nil
	}
	manager.notifyLocked()
}

func (manager *Manager) checkReplacement(current *generation, snapshot Snapshot, force bool) (bool, error) {
	if current != nil {
		if manager.linux && current.snapshot.Config.MachineIdentity() != snapshot.Config.MachineIdentity() {
			return false, errors.New("restart required for machine credential identity changes")
		}
		if !force && current.snapshot.Fingerprint == snapshot.Fingerprint {
			return true, nil
		}
		return false, validateReplacement(current.snapshot, snapshot)
	}
	if manager.linux && snapshot.Config.AutomountSyncEnabled() {
		if runtimeErr := snapshot.Config.RequireSupportedRuntime(); runtimeErr != nil {
			return false, fmt.Errorf("validate initial automount runtime: %w", runtimeErr)
		}
	}
	if validationErr := snapshot.Config.Validate(); validationErr != nil {
		return false, fmt.Errorf("validate initial configuration: %w", validationErr)
	}
	return false, nil
}

func (manager *Manager) discardCandidate(ctx context.Context, candidate Candidate, cause error) error {
	if candidate.Close == nil {
		return cause
	}
	entry := &generation{candidate: candidate, retired: true, disposing: true, disposed: make(chan struct{})}
	manager.mu.Lock()
	manager.retired[entry] = true
	manager.mu.Unlock()
	go manager.dispose(entry)
	select {
	case <-entry.disposed:
		return errors.Join(cause, entry.closeErr)
	default:
	}
	select {
	case <-entry.disposed:
		return errors.Join(cause, entry.closeErr)
	case <-ctx.Done():
		return errors.Join(cause, ctx.Err())
	}
}

func (manager *Manager) checkPreparedCandidate(cfg *config.Config, candidate Candidate) error {
	if manager.linux && cfg.AutomountSyncEnabled() && candidate.Ready != nil && candidate.Ready() && candidate.MachineRead == nil {
		return errors.New("factory returned no protected automount machine session provider")
	}
	if manager.linux && cfg.ReadOnlyQueriesEnabled() && candidate.Ready != nil && candidate.Ready() && candidate.Queries == nil {
		return errors.New("factory returned no read-only identity query provider")
	}
	return manager.validatePreparedCandidate(cfg, candidate)
}

func (manager *Manager) publishReload(ctx context.Context, snapshot Snapshot, candidate Candidate, owned *bool) (bool, error) {
	closePrevious, commitFailed, err := manager.publishReloadLocked(ctx, snapshot, candidate, owned)
	if err != nil {
		return commitFailed, err
	}
	if closePrevious != nil {
		manager.retire(closePrevious)
	}
	return false, nil
}

func (manager *Manager) publishReloadLocked(ctx context.Context, snapshot Snapshot, candidate Candidate, owned *bool) (*generation, bool, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed || ctx.Err() != nil {
		if err := ctx.Err(); err != nil {
			return nil, false, fmt.Errorf("publish reload generation: %w", err)
		}
		return nil, false, ErrClosed
	}
	if candidate.Commit != nil {
		if err := commitCandidate(ctx, candidate.Commit); err != nil {
			return nil, true, err
		}
	}
	previous := manager.current
	manager.status.Generation++
	generationContext, generationCancel := context.WithCancel(manager.lifecycle)
	manager.current = &generation{candidate: candidate, snapshot: snapshot, revision: manager.status.Generation, disposed: make(chan struct{}), context: generationContext, cancel: generationCancel}
	close(manager.generationChanged)
	manager.generationChanged = make(chan struct{})
	*owned = false
	select {
	case <-manager.ready:
	default:
		close(manager.ready)
	}
	closePrevious := manager.markReloadRetiredLocked(previous)
	manager.notifyLocked()
	return closePrevious, false, nil
}

func commitCandidate(ctx context.Context, commit func(context.Context) error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("commit reload generation panicked: %v", recovered)
		}
	}()
	return commit(ctx)
}

func (manager *Manager) markReloadRetiredLocked(previous *generation) *generation {
	if previous == nil {
		return nil
	}
	previous.cancel()
	if previous.candidate.Retire != nil {
		previous.candidate.Retire()
	}
	if previous.candidate.Queries != nil {
		previous.candidate.Queries.Retire()
	}
	previous.retired = true
	manager.retired[previous] = true
	if previous.refs != 0 {
		return nil
	}
	previous.disposing = true
	return previous
}

func (manager *Manager) validateReloadProfile(cfg *config.Config) error {
	if manager.proxy {
		profile := config.WindowsProxyProfile
		if manager.linux {
			profile = config.LinuxWinbindProfile
		}
		if cfg.Profile() != profile {
			return config.ErrRuntimeUnsupported
		}
		return nil
	}
	if cfg.Profile() == config.WindowsProxyProfile {
		return config.ErrRuntimeUnsupported
	}
	if err := cfg.RequireLegacyRuntime(); err != nil {
		return fmt.Errorf("validate legacy reload runtime: %w", err)
	}
	return nil
}

func validateReplacement(current, next Snapshot) error {
	if err := current.Config.ValidateReload(next.Config); err != nil {
		return fmt.Errorf("validate configuration changes: %w", err)
	}
	if current.RestartFingerprint != next.RestartFingerprint {
		return errors.New("restart required for listener identity or logging TLS input changes")
	}
	return nil
}

func (manager *Manager) validatePreparedCandidate(cfg *config.Config, candidate Candidate) error {
	if !manager.proxy {
		if candidate.Handler == nil {
			return errors.New("factory returned no request handler")
		}
		return nil
	}
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return fmt.Errorf("validate prepared proxy generation settings: %w", err)
	}
	winbind := manager.linux && cfg.WinbindEnabled()
	if (candidate.Handler != nil) != winbind || candidate.ProxyHealth == nil || candidate.Retire == nil ||
		manager.linux && candidate.Ready == nil ||
		settings.DNS.Enabled && candidate.ForwardDNS == nil ||
		settings.Kerberos.Enabled && candidate.ForwardKRB == nil ||
		settings.LDAP.Enabled && candidate.LDAP == nil {
		return errors.New("factory returned an incomplete proxy generation")
	}
	return nil
}

func (manager *Manager) retire(entry *generation) {
	if manager.proxy && entry.candidate.Close != nil {
		go manager.dispose(entry)
	} else {
		manager.dispose(entry)
	}
}

func (manager *Manager) dispose(entry *generation) {
	var err error
	if entry.candidate.Close != nil {
		err = closeCandidate(entry.candidate.Close)
	}
	manager.mu.Lock()
	entry.closeErr = err
	delete(manager.retired, entry)
	if err != nil {
		manager.status.LastError = err.Error()
		manager.closeError = errors.Join(manager.closeError, err)
	}
	manager.notifyLocked()
	close(entry.disposed)
	manager.mu.Unlock()
}

func closeCandidate(closeFn func() error) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("close retired generation panicked: %v", recovered)
		}
	}()
	return closeFn()
}

// HandleRequest dispatches a winbind request through the validated generation.
func (manager *Manager) HandleRequest(request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), defaultRequestTimeout)
	defer cancel()
	return manager.HandleRequestContext(ctx, request)
}

// HandleRequestContext dispatches a winbind request within ctx.
func (manager *Manager) HandleRequestContext(ctx context.Context, request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	entry, release, err := manager.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if entry.candidate.Handler == nil {
		return nil, errors.New("winbind requests are unavailable in the proxy runtime")
	}
	var response *protocol.WinbinddResponse
	if handler, ok := entry.candidate.Handler.(server.ContextRequestHandler); ok {
		response, err = handler.HandleRequestContext(ctx, request)
	} else {
		response, err = entry.candidate.Handler.HandleRequest(request)
	}
	if err != nil {
		return response, fmt.Errorf("dispatch request to active generation: %w", err)
	}
	return response, nil
}

func (manager *Manager) acquire(ctx context.Context) (*generation, func(), error) {
	if manager == nil {
		return nil, nil, ErrClosed
	}
	if ctx == nil {
		return nil, nil, errors.New("request context is required")
	}
	select {
	case <-manager.ready:
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("wait for a ready generation: %w", ctx.Err())
	case <-manager.lifecycle.Done():
		return nil, nil, ErrClosed
	}
	if err := manager.lockWithContext(ctx); err != nil {
		return nil, nil, err
	}
	if err := ctx.Err(); err != nil {
		manager.mu.Unlock()
		return nil, nil, fmt.Errorf("pin active generation: %w", err)
	}
	entry := manager.current
	if manager.closed || entry == nil {
		manager.mu.Unlock()
		return nil, nil, ErrClosed
	}
	entry.refs++
	manager.mu.Unlock()
	var once sync.Once
	return entry, func() {
		once.Do(func() {
			manager.mu.Lock()
			entry.refs--
			closeEntry := entry.retired && entry.refs == 0 && !entry.disposing
			if closeEntry {
				entry.disposing = true
			}
			manager.mu.Unlock()
			if closeEntry {
				manager.retire(entry)
			}
		})
	}, nil
}

func (manager *Manager) lockWithContext(ctx context.Context) error {
	if manager.mu.TryLock() {
		return nil
	}
	timer := time.NewTimer(acquireRetryInterval)
	defer timer.Stop()
	for {
		select {
		case <-timer.C:
			if manager.mu.TryLock() {
				return nil
			}
			timer.Reset(acquireRetryInterval)
		case <-ctx.Done():
			return fmt.Errorf("wait for generation lock: %w", ctx.Err())
		case <-manager.lifecycle.Done():
			return ErrClosed
		}
	}
}

// ForwardDNS routes a DNS payload through the current validated generation.
func (manager *Manager) ForwardDNS(ctx context.Context, payload []byte) ([]byte, error) {
	if manager == nil {
		return nil, ErrClosed
	}
	started := time.Now()
	var response []byte
	var err error
	defer func() { manager.requestCounters.ObserveRequest("dns", time.Since(started), err, len(response) == 0) }()
	entry, release, err := manager.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	if entry.candidate.ForwardDNS == nil {
		err = errors.New("validated DNS forwarding unavailable")
		return nil, err
	}
	response, err = entry.candidate.ForwardDNS(ctx, payload)
	return response, err
}

// ForwardKRB routes a Kerberos payload through the current validated generation.
func (manager *Manager) ForwardKRB(ctx context.Context, payload []byte, transport string) ([]byte, string, string, error) {
	if manager == nil {
		return nil, "", "", ErrClosed
	}
	started := time.Now()
	var response []byte
	var err error
	defer func() {
		manager.requestCounters.ObserveRequest("kerberos", time.Since(started), err, len(response) == 0)
	}()
	entry, release, err := manager.acquire(ctx)
	if err != nil {
		return nil, "", "", err
	}
	defer release()
	if entry.candidate.ForwardKRB == nil {
		err = errors.New("validated Kerberos forwarding unavailable")
		return nil, "", "", err
	}
	var dc, realm string
	response, dc, realm, err = entry.candidate.ForwardKRB(ctx, payload, transport)
	return response, dc, realm, err
}

// Close stops publication and waits for retired generations to drain.
func (manager *Manager) Close(ctx context.Context) error {
	if manager == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("shutdown context is required")
	}
	manager.mu.Lock()
	manager.closed = true
	manager.cancel()
	manager.mu.Unlock()
	select {
	case manager.gate <- struct{}{}:
		defer func() { <-manager.gate }()
	case <-ctx.Done():
		return fmt.Errorf("wait for reload to stop before closing: %w", ctx.Err())
	}
	manager.mu.Lock()
	entry := manager.current
	manager.current = nil
	closeEntry := manager.markReloadRetiredLocked(entry)
	manager.mu.Unlock()
	if closeEntry != nil {
		go manager.dispose(closeEntry)
	}
	for {
		manager.mu.Lock()
		done, changed, closeErr := len(manager.retired) == 0, manager.changed, manager.closeError
		manager.mu.Unlock()
		if done {
			return closeErr
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return fmt.Errorf("drain retired generations: %w", ctx.Err())
		}
	}
}

// ServeLDAP handles a connection through the current validated LDAP generation.
func (manager *Manager) ServeLDAP(conn net.Conn, work *netutil.Work) {
	if manager == nil || work == nil {
		return
	}
	entry, release, err := manager.acquire(work.Context)
	if err != nil {
		return
	}
	defer release()
	if entry.candidate.LDAP == nil {
		return
	}
	entry.candidate.LDAP.ServeConnection(conn, work)
}

// InspectProxy pins and exposes proxy generation state to inspect.
func (manager *Manager) InspectProxy(ctx context.Context, inspect func(*config.Config, Candidate, uint64)) error {
	if manager == nil || !manager.proxy || inspect == nil {
		return errors.New("proxy inspection requires a proxy manager and callback")
	}
	entry, release, err := manager.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	inspect(entry.snapshot.Config.Snapshot(), entry.candidate, entry.revision)
	return nil
}

// Run polls source and reload signals until the manager lifecycle ends.
func (manager *Manager) Run(ctx context.Context, source Source, reload <-chan struct{}, report func(Status, error)) {
	if manager == nil || ctx == nil {
		return
	}
	ticker := time.NewTicker(reloadPollInterval)
	defer ticker.Stop()
	for {
		force := false
		select {
		case <-ctx.Done():
			return
		case <-manager.lifecycle.Done():
			return
		case _, open := <-reload:
			if !open {
				reload = nil
				continue
			}
			force = true
		case <-ticker.C:
		}
		previous := manager.Status()
		err := manager.Reload(ctx, source, force)
		current := manager.Status()
		if report != nil && (previous.LastError != current.LastError || previous.Generation != current.Generation) {
			report(current, err)
		}
	}
}
