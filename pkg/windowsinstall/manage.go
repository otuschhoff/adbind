package windowsinstall

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/keytabutil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/adbind/pkg/windowsservice"
)

// ManageOptions controls bounded inspection and mutation of an installed service.
type ManageOptions struct {
	Name         string
	Timeout      time.Duration
	RequireReady bool
}

// RecoveryStep describes one Service Control Manager recovery action.
type RecoveryStep struct {
	Action string        `json:"action"`
	Delay  time.Duration `json:"delay_ns"`
}

// RecoveryPolicy describes the configured Service Control Manager recovery behavior.
type RecoveryPolicy struct {
	Steps              []RecoveryStep `json:"steps"`
	ResetSeconds       uint32         `json:"reset_seconds"`
	OnNonCrashFailures bool           `json:"on_non_crash_failures"`
	Command            string         `json:"command"`
	RebootMessage      string         `json:"reboot_message"`
}

// ACLCheck reports whether a managed path has the required access policy.
type ACLCheck struct {
	Path     string `json:"path"`
	Policy   string `json:"policy"`
	Verified bool   `json:"verified"`
}

// KeytabSummary reports credential artifact validation without exposing key material.
type KeytabSummary struct {
	State    string               `json:"state"`
	Identity keytabutil.Selection `json:"identity"`
}

// UpstreamSettings reports non-secret LDAP upstream configuration.
type UpstreamSettings struct {
	Server           string `json:"server"`
	BaseDN           string `json:"base_dn"`
	Protection       string `json:"protection"`
	UseTLS           bool   `json:"use_tls"`
	TLSCAFile        string `json:"tls_ca_file"`
	TLSRevocation    string `json:"tls_revocation"`
	DisableReadHedge bool   `json:"disable_read_hedge"`
	PageSize         int    `json:"page_size"`
}

// NonSecretConfig is the configuration portion safe to expose in installation status.
type NonSecretConfig struct {
	Domain        config.DomainConfig      `json:"domain"`
	CacheLimits   config.CacheLimitsConfig `json:"cache_limits"`
	ServiceLimits netutil.Limits           `json:"service_limits"`
	DNSCache      config.DNSCacheConfig    `json:"dns_cache"`
	Kerberos      *config.KerberosConfig   `json:"kerberos"`
	UpstreamLDAP  UpstreamSettings         `json:"upstream_ldap"`
}

const (
	defaultManageTimeout   = 30 * time.Second
	inspectionPollInterval = 50 * time.Millisecond
)

func nonSecretConfig(cfg *config.Config) *NonSecretConfig {
	if cfg == nil {
		return nil
	}
	return &NonSecretConfig{
		Domain: cfg.Domain, CacheLimits: cfg.CacheLimits, ServiceLimits: cfg.ServiceLimits,
		DNSCache: cfg.DNSCache, Kerberos: cfg.Kerberos, UpstreamLDAP: UpstreamSettings{
			Server: cfg.LDAP.Server, BaseDN: cfg.LDAP.BaseDN, Protection: cfg.LDAP.Protection, UseTLS: cfg.LDAP.UseTLS,
			TLSCAFile: cfg.LDAP.TLSCAFile, TLSRevocation: cfg.LDAP.TLSRevocation,
			DisableReadHedge: cfg.LDAP.DisableReadHedge, PageSize: cfg.LDAP.PageSize,
		},
	}
}

// ServiceView describes the current owned service installation and readiness.
type ServiceView struct {
	SchemaVersion   int                         `json:"schema_version"`
	Name            string                      `json:"name"`
	Installed       bool                        `json:"installed"`
	SCMState        string                      `json:"scm_state"`
	Readiness       string                      `json:"readiness"`
	ProcessID       uint32                      `json:"process_id"`
	Win32ExitCode   uint32                      `json:"win32_exit_code"`
	ServiceExitCode uint32                      `json:"service_exit_code"`
	Startup         string                      `json:"startup,omitempty"`
	DelayedStart    bool                        `json:"delayed_start"`
	Executable      string                      `json:"executable,omitempty"`
	Account         string                      `json:"account,omitempty"`
	ServiceSID      string                      `json:"service_sid,omitempty"`
	Generation      uint64                      `json:"configuration_generation"`
	Paths           *windowsplatform.Paths      `json:"paths,omitempty"`
	Settings        *config.WindowsSettings     `json:"settings,omitempty"`
	Configuration   *NonSecretConfig            `json:"configuration,omitempty"`
	Keytab          *KeytabSummary              `json:"keytab_validation,omitempty"`
	ACLs            []ACLCheck                  `json:"acl_checks,omitempty"`
	Recovery        *RecoveryPolicy             `json:"recovery,omitempty"`
	EventLog        *logging.EventLogSourceInfo `json:"eventlog_source,omitempty"`
	Daemon          *windowsservice.Status      `json:"daemon,omitempty"`
}

func normalizeManage(opts ManageOptions) (ManageOptions, error) {
	if opts.Name == "" {
		opts.Name = "adbind"
	}
	// Share enable's instance-name validation without requiring its input flags.
	if err := ValidateOptions(Options{Name: opts.Name, Config: "required", Binary: "required"}); err != nil {
		return opts, err
	}
	if opts.Timeout == 0 {
		opts.Timeout = defaultManageTimeout
	}
	if opts.Timeout < time.Millisecond || opts.Timeout > defaultManageTimeout {
		return opts, errors.New("service command timeout must be between 1ms and 30s")
	}
	return opts, nil
}

type serviceControl interface {
	snapshot(context.Context) (ServiceView, error)
	stop(context.Context) error
	disable(context.Context) error
	start(context.Context) error
}

func inspectService(ctx context.Context, opts ManageOptions, control serviceControl) (ServiceView, error) {
	if ctx == nil || control == nil {
		return ServiceView{}, errors.New("service inspection requires context and control")
	}
	var last ServiceView
	for {
		hasReadinessSnapshot := opts.RequireReady && last.SchemaVersion == installSchemaVersion
		if err := ctx.Err(); err != nil {
			return finishInspection(last, hasReadinessSnapshot, err)
		}
		view, err := control.snapshot(ctx)
		if err != nil {
			return finishSnapshot(ctx, last, hasReadinessSnapshot, err)
		}
		last = view
		if !opts.RequireReady || view.Readiness == "ready" || !view.Installed || view.SCMState == "stopped" {
			return view, nil
		}
		waitErr := waitInspection(ctx)
		// A non-ready status is still an inspected result on deadline.
		if errors.Is(waitErr, context.DeadlineExceeded) {
			return last, nil
		}
		if waitErr != nil {
			return ServiceView{}, waitErr
		}
	}
}

func finishSnapshot(ctx context.Context, last ServiceView, hasReadinessSnapshot bool, err error) (ServiceView, error) {
	if hasReadinessSnapshot && ctx.Err() == context.DeadlineExceeded && errors.Is(err, context.DeadlineExceeded) {
		return last, nil
	}
	return ServiceView{}, err
}

func finishInspection(last ServiceView, hasReadinessSnapshot bool, err error) (ServiceView, error) {
	if hasReadinessSnapshot && errors.Is(err, context.DeadlineExceeded) {
		return last, nil
	}
	return last, fmt.Errorf("inspect Windows service readiness: %w", err)
}

func mutateService(ctx context.Context, opts ManageOptions, operation string, control serviceControl) (ServiceView, error) {
	if ctx == nil || control == nil {
		return ServiceView{}, errors.New("service mutation requires context and control")
	}
	if operation != "disable" && operation != "restart" {
		return ServiceView{}, errors.New("unsupported service mutation")
	}
	if err := ctx.Err(); err != nil {
		return ServiceView{}, fmt.Errorf("begin Windows service %s: %w", operation, err)
	}
	if err := control.stop(ctx); err != nil {
		return ServiceView{}, fmt.Errorf("%s stop failed: %w", operation, err)
	}
	switch operation {
	case "disable":
		return disableStoppedService(ctx, control)
	case "restart":
		if err := control.start(ctx); err != nil {
			return ServiceView{}, fmt.Errorf("service stopped but restart failed: %w", err)
		}
	default:
		return ServiceView{}, errors.New("unsupported service mutation")
	}
	return verifyRestart(ctx, opts, control)
}

func disableStoppedService(ctx context.Context, control serviceControl) (ServiceView, error) {
	if err := control.disable(ctx); err != nil {
		return ServiceView{}, fmt.Errorf("service stopped but disabling startup failed: %w", err)
	}
	view, err := control.snapshot(ctx)
	if err != nil {
		return ServiceView{}, err
	}
	if view.SCMState != "stopped" || view.Startup != "disabled" {
		return ServiceView{}, errors.New("disable did not leave the owned service stopped and disabled")
	}
	return view, nil
}

func verifyRestart(ctx context.Context, opts ManageOptions, control serviceControl) (ServiceView, error) {
	var last ServiceView
	for {
		if err := ctx.Err(); err != nil {
			return ServiceView{}, fmt.Errorf("restart verification failed: scm=%s readiness=%s: %w", last.SCMState, last.Readiness, err)
		}
		view, err := control.snapshot(ctx)
		if err != nil {
			return ServiceView{}, fmt.Errorf("restart control inspection failed: %w", err)
		}
		last = view
		if view.SCMState == "stopped" {
			return ServiceView{}, fmt.Errorf("restarted service stopped (win32=%d service_specific=%d)", view.Win32ExitCode, view.ServiceExitCode)
		}
		if view.Daemon != nil && view.Daemon.ProcessState == "running" && (!opts.RequireReady || view.Readiness == "ready") {
			return view, nil
		}
		if err := waitInspection(ctx); err != nil {
			return ServiceView{}, fmt.Errorf("restart verification failed: scm=%s readiness=%s: %w", view.SCMState, view.Readiness, err)
		}
	}
}

func waitInspection(ctx context.Context) error {
	timer := time.NewTimer(inspectionPollInterval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("wait to poll Windows service status: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}
