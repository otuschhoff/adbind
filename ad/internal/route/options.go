package route

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
)

type Options struct {
	Domain    string
	Debug     bool
	Log       func(string, string, ...any)
	LogPrefix func(string) string
	Persist   func()
	Resolve   func(string) ([]string, error)
	ProbeDNS  func(context.Context, *Router, string, *DC)
	Classify  func(error) FailureKind
}

func (r *Router) logf(level, format string, args ...any) {
	if r.options.Log != nil {
		r.options.Log(level, format, args...)
	}
}

func (r *Router) persist() {
	if r.options.Persist != nil {
		r.options.Persist()
	}
}

func (r *Router) resolve(host string) ([]string, error) {
	if r.options.Resolve == nil {
		return nil, errors.New("router has no host resolver")
	}
	return r.options.Resolve(host)
}

func (r *Router) classify(err error) FailureKind {
	if r.options.Classify != nil {
		return r.options.Classify(err)
	}
	return ClassifyError(err)
}

func (r *Router) retryable(err error) bool {
	switch r.classify(err) {
	case FailureTransport, FailureTimeout, FailureUnavailable:
		return true
	default:
		return false
	}
}

type workers struct {
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	active  int
	stopped bool
}

func (w *workers) initialize() {
	if w.done == nil {
		w.ctx, w.cancel = context.WithCancel(context.Background())
		w.done = make(chan struct{})
	}
}

func (r *Router) async(fn func(context.Context)) {
	w := &r.workers
	w.mu.Lock()
	w.initialize()
	if w.stopped {
		w.mu.Unlock()
		return
	}
	w.active++
	ctx := w.ctx
	w.mu.Unlock()
	go func() {
		defer func() {
			w.mu.Lock()
			w.active--
			if w.stopped && w.active == 0 {
				close(w.done)
			}
			w.mu.Unlock()
		}()
		fn(ctx)
	}()
}

func (r *Router) Close(ctx context.Context) error {
	w := &r.workers
	w.mu.Lock()
	w.initialize()
	if !w.stopped {
		w.stopped = true
		w.cancel()
		if w.active == 0 {
			close(w.done)
		}
	}
	done := w.done
	w.mu.Unlock()
	r.mu.Lock()
	r.healthStopped = true
	r.mu.Unlock()
	err := errors.Join(r.discoveryFlights.Close(ctx), r.roleFlights.Close(ctx))
	select {
	case <-done:
		return err
	default:
	}
	select {
	case <-done:
		return err
	case <-ctx.Done():
		return errors.Join(err, ctx.Err())
	}
}

func (r *Router) RoleCheck(ctx context.Context, key string, fn func(context.Context) (any, error)) (any, error, bool) {
	return r.roleFlights.Do(ctx, key, fn)
}

func (r *Router) CheckRole(ctx context.Context, host string, port uint16, role DCRole, dial func(context.Context, string, uint16) bool) {
	if host == "" || dial == nil {
		return
	}
	value, err, shared := r.RoleCheck(ctx, fmt.Sprintf("rolecheck|tcp|%s|%s|%d", strings.ToLower(host), roleName(role), port),
		func(work context.Context) (any, error) { return dial(work, host, port), nil })
	if err != nil {
		r.logf("debug", "%s %s role check for %s:%d failed: %v", r.logPrefix(), roleName(role), host, port, err)
		return
	}
	if r.DebugEnabled() && shared {
		r.logf("debug", "%s Reused in-flight %s role check for %s:%d", r.logPrefix(), roleName(role), host, port)
	}
	if reachable, _ := value.(bool); reachable {
		r.markDCRole(host, role)
	} else {
		r.logf("debug", "%s Skipping %s role mark for %s:%d (TCP handshake failed)", r.logPrefix(), roleName(role), host, port)
	}
}

func (r *Router) DebugEnabled() bool { return r.debugLoggingEnabled() }
func (r *Router) InitializeDebug(enabled bool) {
	r.mu.Lock()
	r.debug = enabled
	r.mu.Unlock()
}
func (r *Router) LogPrefix() string                 { return r.logPrefix() }
func (r *Router) MarkRole(host string, role DCRole) { r.markDCRole(host, role) }
func (r *Router) SetPreference(host string, role DCRole, priority, weight uint16) {
	r.mu.Lock()
	defer r.mu.Unlock()
	entry := r._ensureEntry(host)
	if entry.preferences == nil {
		entry.preferences = make(map[DCRole]srvPreference)
	}
	entry.preferences[role] = srvPreference{priority, weight}
}

func (r *Router) UpdateSiteSRVWithResolver(site string, records []*net.SRV, resolve func(string) ([]string, error)) {
	r.updateSiteSRV(site, records, resolve)
}

const (
	discoverySuccessDelay = 30 * time.Second
	discoveryFailureDelay = time.Second
)

func (r *Router) discover(ctx context.Context, fn func(context.Context) error) error {
	_, err, _ := r.discoveryFlights.Do(ctx, "discovery", func(work context.Context) (any, error) {
		r.mu.RLock()
		next, prior := r.discoveryNext, r.discoveryErr
		r.mu.RUnlock()
		if time.Now().Before(next) {
			return nil, prior
		}
		err := fn(work)
		if work.Err() == nil {
			delay := discoverySuccessDelay
			if err != nil {
				delay = discoveryFailureDelay
			}
			r.mu.Lock()
			r.discoveryNext, r.discoveryErr = time.Now().Add(delay), err
			r.mu.Unlock()
		}
		return nil, err
	})
	return err
}

func (r *Router) Discover(ctx context.Context, fn func(context.Context) error) error {
	return r.discover(ctx, fn)
}

type SavedDC struct {
	DC        DC
	LocalSite bool
}

type State struct {
	Domain, Site string
	Order        []string
	DCs          []SavedDC
}

func (r *Router) State() State {
	r.mu.RLock()
	defer r.mu.RUnlock()
	state := State{Domain: r.domain, Site: r.localSiteName, Order: append([]string(nil), r.order...)}
	for _, entry := range r.entries {
		state.DCs = append(state.DCs, SavedDC{DC: *entry.dc.clone(), LocalSite: entry.localSite})
	}
	return state
}

// Restore is an application adapter boundary, not an automatic disk read.
func (r *Router) Restore(state State) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.localSiteName, r.order = state.Site, append([]string(nil), state.Order...)
	r.entries = make(map[string]*dcEntry, len(state.DCs))
	for _, dc := range state.DCs {
		r.entries[strings.ToLower(dc.DC.FQDN)] = &dcEntry{dc: *dc.DC.clone(), localSite: dc.LocalSite}
	}
}
