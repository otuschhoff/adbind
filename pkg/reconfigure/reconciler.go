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

// New creates a reconfiguration manager using prepare to build generations.
func New(prepare Prepare) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{gate: make(chan struct{}, 1), ready: make(chan struct{}), changed: make(chan struct{}), generationChanged: make(chan struct{}), lifecycle: ctx, cancel: cancel, prepare: prepare, retired: make(map[*generation]bool)}
}

// NewProxy opts into proxy-only generation ownership, without a winbind handler
// or Linux host mutations. Process entry points still enforce the host profile.
func NewProxy(prepare Prepare) *Manager {
	manager := New(prepare)
	manager.proxy = true
	return manager
}

// NewLinux owns the independently enabled winbind and proxy surfaces.
func NewLinux(prepare Prepare) *Manager {
	manager := NewProxy(prepare)
	manager.linux = true
	return manager
}

// Status returns a consistent snapshot of manager state.
func (manager *Manager) Status() Status {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	status := manager.status
	status.Retired = len(manager.retired)
	status.Closed = manager.closed
	return status
}

// Ready reports whether the current generation is available and healthy.
func (manager *Manager) Ready() bool {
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
	close(manager.changed)
	manager.changed = make(chan struct{})
}

func (manager *Manager) recordReloadFailureLocked(fingerprint [32]byte, commitFailed bool, err error) {
	if manager.failedFingerprint != fingerprint {
		manager.failedAttempts = 0
	}
	manager.failedFingerprint = fingerprint
	manager.failedAttempts++
	delay := 30 * time.Second
	for index := 1; index < manager.failedAttempts && delay < 5*time.Minute; index++ {
		delay *= 2
	}
	if delay > 5*time.Minute {
		delay = 5 * time.Minute
	}
	semanticFailure := dcrouter.ClassifyError(err) == dcrouter.FailureCredentials ||
		dcrouter.ClassifyError(err) == dcrouter.FailureAuthorization
	manager.retryAt, manager.commitBlocked, manager.lastFailure = time.Now().Add(delay), commitFailed || semanticFailure, err
}

// Reload validates, prepares, and atomically publishes changed configuration.
func (manager *Manager) Reload(ctx context.Context, source Source, force bool) (err error) {
	if ctx == nil || source == nil || manager.prepare == nil {
		return errors.New("reload requires context, source and resource factory")
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	stop := context.AfterFunc(manager.lifecycle, cancel)
	defer stop()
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
	defer func() {
		manager.mu.Lock()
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
		manager.mu.Unlock()
	}()
	snapshot, err := source(ctx)
	if err != nil {
		return err
	}
	snapshot.Config = snapshot.Config.Snapshot()
	if snapshot.Config == nil {
		return errors.New("source returned no configuration")
	}
	if profileErr := manager.validateReloadProfile(snapshot.Config); profileErr != nil {
		return profileErr
	}
	manager.mu.Lock()
	current := manager.current
	capacity := len(manager.retired) < 2
	blocked := !force && snapshot.Fingerprint == manager.failedFingerprint && manager.lastFailure != nil && (manager.commitBlocked || time.Now().Before(manager.retryAt))
	previousFailure := manager.lastFailure
	manager.mu.Unlock()
	if blocked {
		return previousFailure
	}
	attempted = &snapshot
	if current == nil && manager.linux && snapshot.Config.AutomountSyncEnabled() {
		if runtimeErr := snapshot.Config.RequireSupportedRuntime(); runtimeErr != nil {
			return fmt.Errorf("validate initial automount runtime: %w", runtimeErr)
		}
	}
	switch {
	case current != nil:
		if manager.linux && current.snapshot.Config.MachineIdentity() != snapshot.Config.MachineIdentity() {
			return errors.New("restart required for machine credential identity changes")
		}
		if !force && current.snapshot.Fingerprint == snapshot.Fingerprint {
			return nil
		}
		if validationErr := validateReplacement(current.snapshot, snapshot); validationErr != nil {
			return validationErr
		}
	default:
		if validationErr := snapshot.Config.Validate(); validationErr != nil {
			return fmt.Errorf("validate initial configuration: %w", validationErr)
		}
	}
	if !capacity {
		return ErrCapacity
	}
	candidate, err := manager.prepare(ctx, snapshot.Config.Snapshot())
	owned := true
	defer func() {
		if owned && candidate.Close != nil {
			entry := &generation{candidate: candidate, retired: true, disposing: true, disposed: make(chan struct{})}
			manager.mu.Lock()
			manager.retired[entry] = true
			manager.mu.Unlock()
			go manager.dispose(entry)
			select {
			case <-entry.disposed:
				err = errors.Join(err, entry.closeErr)
			case <-ctx.Done():
				err = errors.Join(err, ctx.Err())
			}
		}
	}()
	if err != nil {
		return err
	}
	if manager.linux && snapshot.Config.AutomountSyncEnabled() && candidate.Ready != nil && candidate.Ready() && candidate.MachineRead == nil {
		return errors.New("factory returned no protected automount machine session provider")
	}
	if manager.linux && snapshot.Config.ReadOnlyQueriesEnabled() && candidate.Ready != nil && candidate.Ready() && candidate.Queries == nil {
		return errors.New("factory returned no read-only identity query provider")
	}
	if validationErr := manager.validatePreparedCandidate(snapshot.Config, candidate); validationErr != nil {
		return validationErr
	}
	latest, err := source(ctx)
	if err != nil {
		return err
	}
	if latest.Fingerprint != snapshot.Fingerprint || latest.RestartFingerprint != snapshot.RestartFingerprint {
		return ErrChanged
	}
	manager.mu.Lock()
	if manager.closed || ctx.Err() != nil {
		manager.mu.Unlock()
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("publish reload generation: %w", err)
		}
		return ErrClosed
	}
	if candidate.Commit != nil {
		if err := candidate.Commit(ctx); err != nil {
			commitFailed = true
			manager.mu.Unlock()
			return err
		}
	}
	previous := manager.current
	manager.status.Generation++
	generationContext, generationCancel := context.WithCancel(manager.lifecycle)
	manager.current = &generation{candidate: candidate, snapshot: snapshot, revision: manager.status.Generation, disposed: make(chan struct{}), context: generationContext, cancel: generationCancel}
	close(manager.generationChanged)
	manager.generationChanged = make(chan struct{})
	owned = false
	select {
	case <-manager.ready:
	default:
		close(manager.ready)
	}
	var closePrevious *generation
	if previous != nil {
		previous.cancel()
		if previous.candidate.Retire != nil {
			previous.candidate.Retire()
		}
		if previous.candidate.Queries != nil {
			previous.candidate.Queries.Retire()
		}
		previous.retired = true
		manager.retired[previous] = true
		if previous.refs == 0 {
			previous.disposing = true
			closePrevious = previous
		}
	}
	manager.notifyLocked()
	manager.mu.Unlock()
	if closePrevious != nil {
		manager.retire(closePrevious)
	}
	return nil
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
		err = entry.candidate.Close()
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

// HandleRequest dispatches a winbind request through the validated generation.
func (manager *Manager) HandleRequest(request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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
	for !manager.mu.TryLock() {
		timer := time.NewTimer(5 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return nil, nil, fmt.Errorf("wait for generation lock: %w", ctx.Err())
		case <-manager.lifecycle.Done():
			timer.Stop()
			return nil, nil, ErrClosed
		}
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

// ForwardDNS routes a DNS payload through the current validated generation.
func (manager *Manager) ForwardDNS(ctx context.Context, payload []byte) ([]byte, error) {
	started := time.Now()
	var response []byte
	var err error
	defer func() { stats.ObserveRequest("dns", time.Since(started), err, len(response) == 0) }()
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
	started := time.Now()
	var response []byte
	var err error
	defer func() { stats.ObserveRequest("kerberos", time.Since(started), err, len(response) == 0) }()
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
	if ctx == nil {
		return errors.New("shutdown context is required")
	}
	manager.cancel()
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
	if entry != nil {
		entry.cancel()
		if entry.candidate.Retire != nil {
			entry.candidate.Retire()
		}
		if entry.candidate.Queries != nil {
			entry.candidate.Queries.Retire()
		}
		entry.retired = true
		manager.retired[entry] = true
	}
	closeEntry := entry != nil && entry.refs == 0 && !entry.disposing
	if closeEntry {
		entry.disposing = true
	}
	manager.mu.Unlock()
	if closeEntry {
		go manager.dispose(entry)
	}
	for {
		manager.mu.Lock()
		done, changed := len(manager.retired) == 0, manager.changed
		manager.mu.Unlock()
		if done {
			manager.mu.Lock()
			err := manager.closeError
			manager.mu.Unlock()
			return err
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
	entry, release, err := manager.acquire(work.Context)
	if err != nil {
		stats.ObserveRequest("ldap", 0, err, true)
		return
	}
	defer release()
	if entry.candidate.LDAP == nil {
		stats.ObserveRequest("ldap", 0, errors.New("validated LDAP generation unavailable"), true)
		return
	}
	entry.candidate.LDAP.ServeConnection(conn, work)
}

// InspectProxy pins and exposes proxy generation state to inspect.
func (manager *Manager) InspectProxy(ctx context.Context, inspect func(*config.Config, Candidate, uint64)) error {
	if !manager.proxy || inspect == nil {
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
	ticker := time.NewTicker(2 * time.Second)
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
