package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
)

const maxProxyEngineDomains = 64

// ProxyEngine transfers ownership of prepared proxy, logging and domain owners
// to the shared lifecycle. Preparation/bootstrap remains the factory's job.
type ProxyEngine struct {
	service    *proxylisteners.Service
	logger     *logging.Logger
	domains    []*domain.Domain
	generation func() uint64
	done       chan error
	once       sync.Once
	closed     chan struct{}
	closeErr   error
	afterClose func() error
}

// NewProxyEngine takes ownership of prepared proxy resources for service operation.
func NewProxyEngine(service *proxylisteners.Service, logger *logging.Logger, generation func() uint64, domains ...*domain.Domain) (*ProxyEngine, error) {
	if service == nil || logger == nil || generation == nil || len(domains) == 0 || len(domains) > maxProxyEngineDomains {
		return nil, errors.New("proxy engine requires prepared listeners, logging, generation and protected domains")
	}
	seen := make(map[*domain.Domain]struct{}, len(domains))
	for _, item := range domains {
		if item == nil {
			return nil, errors.New("proxy engine domains must be non-nil and unique")
		}
		if _, dup := seen[item]; dup {
			return nil, errors.New("proxy engine domains must be non-nil and unique")
		}
		seen[item] = struct{}{}
	}
	engine := &ProxyEngine{
		service: service, logger: logger, generation: generation,
		domains: append([]*domain.Domain(nil), domains...), done: make(chan error, 1), closed: make(chan struct{}),
	}
	go func() { engine.done <- service.Wait() }()
	return engine, nil
}

// Snapshot captures current listener, domain, logging, and generation health.
func (e *ProxyEngine) Snapshot() Report {
	if e == nil || e.generation == nil {
		return Report{}
	}
	roles := [...]dcrouter.DCRole{dcrouter.DCRoleDNS, dcrouter.DCRoleKRB, dcrouter.DCRoleLDAP}
	report := Report{
		Generation: e.generation(), Listeners: e.service.Snapshot(), Logging: e.logger.Health(),
		LDAPMetrics: e.service.LDAPMetrics(),
		DCs:         make([]dcrouter.HealthSnapshot, 0, len(e.domains)*len(roles)),
	}
	for _, item := range e.domains {
		for _, role := range roles {
			report.DCs = append(report.DCs, item.RuntimeHealth(role))
		}
	}
	return report
}

// Done returns the channel closed with the listener service's terminal result.
func (e *ProxyEngine) Done() <-chan error {
	if e == nil {
		return nil
	}
	return e.done
}

// DiagnosticLogger returns the logger retained for lifecycle diagnostics.
func (e *ProxyEngine) DiagnosticLogger() *logging.Logger {
	if e == nil {
		return nil
	}
	return e.logger
}

// Close drains the engine's owned resources, subject to the supplied context.
// Panics during resource close are recovered as errors without deadlocking waiters.
func (e *ProxyEngine) Close(ctx context.Context) error {
	if e == nil || e.closed == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("shutdown context is required")
	}
	e.once.Do(func() {
		go func() {
			defer close(e.closed)
			defer func() {
				if recovered := recover(); recovered != nil {
					e.closeErr = errors.Join(e.closeErr, fmt.Errorf("proxy engine close panicked: %v", recovered))
				}
			}()
			e.closeErr = e.service.Close()
			for _, item := range e.domains {
				e.closeErr = errors.Join(e.closeErr, item.Close())
			}
			if e.afterClose != nil {
				e.closeErr = errors.Join(e.closeErr, e.afterClose())
			}
			e.closeErr = errors.Join(e.closeErr, e.logger.CloseContext(ctx))
		}()
	})
	select {
	case <-e.closed:
		return e.closeErr
	default:
	}
	select {
	case <-e.closed:
		return e.closeErr
	case <-ctx.Done():
		return fmt.Errorf("wait for proxy engine to close: %w", ctx.Err())
	}
}
