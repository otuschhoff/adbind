package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

// PolicyStatus is bounded, non-secret runtime metadata. Full paths and query
// projections belong to the owned service show command, not the control frame.
type PolicyStatus struct {
	CredentialBackend credentialbackend.Kind `json:"credential_backend"`
	Domain            string                 `json:"domain"`
	Principal         string                 `json:"principal"`
	Protection        string                 `json:"ldap_protection"`
	QueryCache        bool                   `json:"query_cache_enabled"`
	QueryTTL          time.Duration          `json:"query_cache_ttl"`
	SearchBases       int                    `json:"search_base_count"`
	Attributes        int                    `json:"allowed_attribute_count"`
	Auth              config.EffectiveAuth   `json:"authentication"`
}

// GenerationEngine owns the running managed proxy and its configuration generation.
type GenerationEngine struct {
	service  *proxylisteners.Service
	logger   *logging.Logger
	manager  *reconfigure.Manager
	opts     InstalledOptions
	restore  func() error
	cancel   context.CancelFunc
	monitor  context.Context
	watching chan struct{}
	done     chan error
	once     sync.Once
	closed   chan struct{}
	closeErr error
}

func newGenerationEngine(service *proxylisteners.Service, logger *logging.Logger, manager *reconfigure.Manager, opts InstalledOptions, restore func() error) *GenerationEngine {
	engine := &GenerationEngine{
		service: service, logger: logger, manager: manager, opts: opts, restore: restore,
		done: make(chan error, 1), watching: make(chan struct{}), closed: make(chan struct{}),
	}
	ctx, cancel := context.WithCancel(context.Background())
	engine.cancel = cancel
	// This context belongs to the process, not a reload preparation deadline.
	engine.monitor = ctx
	go func() { engine.done <- service.Wait() }()
	return engine
}

func (e *GenerationEngine) watch(source reconfigure.Source) {
	if source == nil {
		close(e.watching)
		return
	}
	go func() {
		defer close(e.watching)
		e.manager.Run(e.monitor, source, nil, func(status reconfigure.Status, err error) {
			event := logging.Event{
				ID: logging.EventLegacy, Severity: logging.SevInfo,
				Component: "configuration", Generation: status.Generation, Outcome: "published", Message: "validated proxy generation published",
			}
			if err != nil {
				event.Severity, event.Outcome, event.ErrorCode, event.Message = logging.SevError, "retained", "reload_rejected", err.Error()
			}
			if emitErr := e.logger.Emit(event); emitErr != nil {
				diagnosticTo(e.logger, "reload_diagnostic_failed")
			}
		})
	}()
}

// Snapshot reports listener and generation health with a bounded policy inspection.
func (e *GenerationEngine) Snapshot() Report {
	report := Report{
		Generation: e.opts.Generation, Listeners: e.service.Snapshot(), Logging: e.logger.Health(),
		CredentialsVerified: e.opts.VerifyCredentials, ServiceSID: e.opts.ServiceSID,
	}
	status := e.manager.Status()
	report.ReloadPreparing, report.ReloadFailed, report.RetiredGenerations = status.Preparing, status.LastError != "", status.Retired
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := e.manager.InspectProxy(ctx, func(cfg *config.Config, candidate reconfigure.Candidate, revision uint64) {
		report.Revision = revision
		if e.opts.ServiceSID == "" {
			report.Generation = revision
		}
		report.DCs, report.LDAPMetrics = candidate.ProxyHealth()
		settings, err := cfg.EffectiveWindowsSettings()
		if err != nil {
			diagnosticTo(e.logger, "effective_policy_inspection_failed")
			return
		}
		cachePolicy, err := cfg.CacheLimits.LDAPPolicy()
		if err != nil {
			diagnosticTo(e.logger, "effective_cache_policy_inspection_failed")
			return
		}
		report.Policy = &PolicyStatus{
			Domain: settings.Domain, Principal: cfg.Kerberos.Principal,
			CredentialBackend: settings.CredentialBackend,
			Protection:        settings.LDAPProxy.Protection, QueryCache: settings.LDAPProxy.CacheEnabled,
			QueryTTL:    cachePolicy.TTL,
			SearchBases: len(settings.LDAPProxy.SearchBases), Attributes: len(settings.LDAPProxy.AllowedAttributes),
			Auth: settings.LDAPProxy.Auth,
		}
	}); err != nil && !errors.Is(err, reconfigure.ErrClosed) {
		diagnosticTo(e.logger, "proxy_snapshot_inspection_failed")
	}
	return report
}

// Done returns the listener service's terminal notification channel.
func (e *GenerationEngine) Done() <-chan error { return e.done }

// DiagnosticLogger returns the generation-owned logger.
func (e *GenerationEngine) DiagnosticLogger() *logging.Logger { return e.logger }

// Close starts shutdown once; ctx limits the caller's wait, not the drain.
func (e *GenerationEngine) Close(ctx context.Context) error {
	if ctx == nil {
		return errors.New("shutdown context is required")
	}
	e.once.Do(func() {
		e.cancel()
		// The caller bounds its wait, not the lifetime of retained owners.
		drain := context.WithoutCancel(ctx)
		go func() {
			e.closeErr = e.service.Close()
			e.closeErr = errors.Join(e.closeErr, e.manager.Close(drain))
			<-e.watching
			e.closeErr = errors.Join(e.closeErr, e.restore(), e.logger.CloseContext(drain))
			close(e.closed)
		}()
	})
	select {
	case <-e.closed:
		return e.closeErr
	case <-ctx.Done():
		return fmt.Errorf("wait for managed proxy generation to close: %w", ctx.Err())
	}
}
