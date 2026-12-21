package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/internal/shutdown"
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
	cancel   context.CancelFunc
	monitor  context.Context
	watching chan struct{}
	done     chan error
	shutdown shutdown.Drain
}

func newGenerationEngine(service *proxylisteners.Service, logger *logging.Logger, manager *reconfigure.Manager, opts InstalledOptions) *GenerationEngine {
	engine := &GenerationEngine{
		service: service, logger: logger, manager: manager, opts: opts,
		done: make(chan error, 1), watching: make(chan struct{}), shutdown: shutdown.New(),
	}
	// This context belongs to the process, not a reload preparation deadline.
	monitor, cancel := context.WithCancel(context.Background())
	engine.monitor = monitor
	engine.cancel = func() { cancel() }
	go func() { engine.done <- service.Wait() }()
	return engine
}

const (
	proxyInspectTimeout = 100 * time.Millisecond
	proxyCleanupTimeout = 5 * time.Second
)

func (e *GenerationEngine) watch(source reconfigure.Source) {
	if source == nil {
		close(e.watching)
		return
	}
	go func() {
		defer close(e.watching)
		defer func() {
			if recover() != nil {
				diagnosticTo(e.logger, "reload_watcher_panic")
			}
		}()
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
	if e == nil {
		return Report{}
	}
	report := Report{
		Generation: e.opts.Generation, Listeners: e.service.Snapshot(), Logging: e.logger.Health(),
		CredentialsVerified: e.opts.VerifyCredentials, ServiceSID: e.opts.ServiceSID,
	}
	status := e.manager.Status()
	report.ReloadPreparing, report.ReloadFailed, report.RetiredGenerations = status.Preparing, status.LastError != "", status.Retired
	ctx, cancel := context.WithTimeout(context.Background(), proxyInspectTimeout)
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
func (e *GenerationEngine) Done() <-chan error {
	if e == nil {
		return nil
	}
	return e.done
}

// DiagnosticLogger returns the generation-owned logger.
func (e *GenerationEngine) DiagnosticLogger() *logging.Logger {
	if e == nil {
		return nil
	}
	return e.logger
}

// Close starts shutdown once; ctx limits the caller's wait, not the drain.
func (e *GenerationEngine) Close(ctx context.Context) error {
	if e == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("shutdown context is required")
	}
	completed, err := e.shutdown.Wait(ctx, e.cancel, func() error {
		// The caller bounds its wait, not the lifetime of retained owners.
		drain := context.WithoutCancel(ctx)
		closeErr := e.service.Close()
		closeErr = errors.Join(closeErr, e.manager.Close(drain))
		<-e.watching
		return errors.Join(closeErr, e.logger.CloseContext(drain))
	})
	if completed {
		return err //nolint:wrapcheck // Preserve the adapter's existing cleanup result.
	}
	return fmt.Errorf("wait for managed proxy generation to close: %w", err)
}
