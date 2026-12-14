package adcli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/testpki"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
)

func TestCredentialConfigValidate(t *testing.T) {
	t.Parallel()

	valid := []CredentialConfig{
		{},
		{Source: "auto", Keytab: "app.keytab"},
		{Source: "auto", Keytab: "app.keytab", CCache: "app.ccache", AllowFallback: true},
		{Source: "keytab", Keytab: "app.keytab"},
		{Source: "pkinit", PKINITCert: "c.pem", PKINITKey: "k.key", PKINITCA: "ca.pem"},
		{Source: "ccache"},
		{Source: "ccache", CCache: "app.ccache"},
		{Source: "sspi"},
	}
	for _, cfg := range valid {
		if err := cfg.Validate(); err != nil {
			t.Fatalf("expected valid config %+v, got %v", cfg, err)
		}
	}

	invalid := []CredentialConfig{
		{Source: "unknown"},
		{Source: "keytab"},
		{Source: "keytab", Keytab: "k", CCache: "c"},
		{Source: "pkinit", PKINITCert: "c.pem"},
		{Source: "pkinit", PKINITCert: "c.pem", PKINITKey: "k.key", Keytab: "k"},
		{Source: "auto", PKINITCA: "ca.pem"},
		{Source: "auto", Keytab: "k", CCache: "c"},
		{Source: "ccache", Keytab: "k"},
		{Source: "sspi", CCache: "c"},
	}
	for _, cfg := range invalid {
		if err := cfg.Validate(); err == nil {
			t.Fatalf("expected invalid config %+v to fail Validate", cfg)
		}
	}
}

func TestCredentialConfigBuildAndFallbackAttempts(t *testing.T) {
	t.Parallel()

	ca := testpki.NewCA(t, "ADCLI PKINIT CA")
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caPath, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Auto precedence: keytab > pkinit > explicit ccache > OS default.
	ktOpts, err := (CredentialConfig{
		Source:        "auto",
		Keytab:        "svc.keytab",
		PKINITCert:    "c.pem",
		PKINITKey:     "k.key",
		Principal:     "svc",
		Realm:         "example.test",
		AllowFallback: true,
	}).Build()
	if err != nil {
		t.Fatalf("Build(keytab): %v", err)
	}
	if ktOpts.Source != kerberos.SourceKeytab || !filepath.IsAbs(ktOpts.Keytab) || ktOpts.Principal != "svc@EXAMPLE.TEST" {
		t.Fatalf("unexpected keytab opts: %+v", ktOpts)
	}

	pkOpts, err := (CredentialConfig{
		Source:     "auto",
		PKINITCert: "c.pem",
		PKINITKey:  "k.key",
		PKINITCA:   caPath,
		Realm:      "example.test",
	}).Build()
	if err != nil {
		t.Fatalf("Build(pkinit): %v", err)
	}
	if pkOpts.Source != kerberos.SourcePKINIT || !filepath.IsAbs(pkOpts.ClientCertFile) || pkOpts.PKINITTrust == nil {
		t.Fatalf("unexpected pkinit opts: %+v", pkOpts)
	}

	// Principal with lowercase realm is canonicalized; mismatched realm is rejected.
	normOpts, err := (CredentialConfig{
		Source:    "keytab",
		Keytab:    "svc.keytab",
		Principal: "svc@example.test",
		Realm:     "EXAMPLE.TEST",
	}).Build()
	if err != nil || normOpts.Principal != "svc@EXAMPLE.TEST" {
		t.Fatalf("expected canonicalized principal svc@EXAMPLE.TEST, got (%+v, %v)", normOpts, err)
	}
	if _, mismatchErr := (CredentialConfig{
		Source:    "keytab",
		Keytab:    "svc.keytab",
		Principal: "svc@OTHER.TEST",
		Realm:     "EXAMPLE.TEST",
	}).Build(); mismatchErr == nil {
		t.Fatal("expected mismatched principal realm to fail Build")
	}

	// Windows auto default without flags selects SSPI.
	winOpts, err := (CredentialConfig{Realm: "example.test"}).buildForGOOS("windows")
	if err != nil || winOpts.Source != kerberos.SourceSSPI {
		t.Fatalf("expected Windows auto default SSPI, got (%+v, %v)", winOpts, err)
	}

	// FallbackAttempts isolates fields across backends and appends SSPI on Windows.
	multi := CredentialConfig{
		Source:        "auto",
		Keytab:        "svc.keytab",
		PKINITCert:    "c.pem",
		PKINITKey:     "k.key",
		PKINITCA:      caPath,
		CCache:        "rel.ccache",
		Principal:     "alice",
		Realm:         "EXAMPLE.TEST",
		AllowFallback: true,
	}
	linuxAttempts := multi.fallbackAttemptsForGOOS("linux")
	if len(linuxAttempts) != 3 || linuxAttempts[0].Source != sourceKeytab ||
		linuxAttempts[1].Source != sourcePKINIT || linuxAttempts[2].Source != sourceCCache {
		t.Fatalf("unexpected linux fallback attempts: %+v", linuxAttempts)
	}
	if linuxAttempts[0].PKINITCert != "" || linuxAttempts[0].CCache != "" ||
		linuxAttempts[1].Keytab != "" || linuxAttempts[1].CCache != "" ||
		linuxAttempts[2].Keytab != "" || linuxAttempts[2].PKINITCert != "" {
		t.Fatalf("fallback attempts leaked unrelated backend fields: %+v", linuxAttempts)
	}

	winAttempts := multi.fallbackAttemptsForGOOS("windows")
	if len(winAttempts) != 4 || winAttempts[3].Source != sourceSSPI || winAttempts[3].Keytab != "" || winAttempts[3].CCache != "" {
		t.Fatalf("unexpected windows fallback attempts: %+v", winAttempts)
	}
}

func TestClientConfigBuild(t *testing.T) {
	t.Parallel()

	ca := testpki.NewCA(t, "LDAP CA")
	dir := t.TempDir()
	caPath := filepath.Join(dir, "ldap-ca.pem")
	if err := os.WriteFile(caPath, ca.PEM, 0o600); err != nil {
		t.Fatal(err)
	}

	opts, err := (ClientConfig{
		Domain:       "Example.Test.",
		DNSServers:   []string{"192.0.2.10", "192.0.2.11:5353"},
		DNSProbeZone: "probe.example.test",
		LDAPCA:       caPath,
		Logger:       slog.Default(),
		Hooks:        (observe.Hooks{}).WithComponent("caller-cli"),
		DNSDiagnostic: func(addns.DiagnosticResult) {
			// Verify diagnostics hook wiring.
		},
	}).Build(kerberos.Options{Source: kerberos.SourceCCache, Realm: "EXAMPLE.TEST"})
	if err != nil {
		t.Fatalf("ClientConfig.Build: %v", err)
	}
	if opts.DNS.Domain != "example.test" ||
		opts.DNS.QualificationPolicy != addns.QualificationOptimistic ||
		len(opts.DNS.Bootstrap) != 2 ||
		len(opts.DNS.BootstrapMethods) != 1 || opts.DNS.BootstrapMethods[0] != addns.BootstrapExplicit ||
		!opts.DNS.Diagnostics.Enabled || opts.Trust == nil || opts.Hooks.Logger == nil ||
		opts.Discovery.Hooks.Component() != "discovery" {
		t.Fatalf("unexpected built ADOptions: %+v", opts)
	}

	// DNSDiagnostic without DNSProbeZone must fail closed.
	if _, err := (ClientConfig{
		Domain: "example.test",
		DNSDiagnostic: func(addns.DiagnosticResult) {
		},
	}).Build(kerberos.Options{}); err == nil {
		t.Fatal("expected DNSDiagnostic without DNSProbeZone to fail ClientConfig.Build")
	}

	if _, err := (ClientConfig{Domain: "127.0.0.1"}).Build(kerberos.Options{}); err == nil {
		t.Fatal("expected IP literal Domain to fail ClientConfig.Build")
	}
}

func TestClientConfigBuildNoDuplicateDiagnostics(t *testing.T) {
	t.Parallel()

	type traceKey struct {
		id    observe.ScopeID
		phase observe.TracePhase
	}
	var mu sync.Mutex
	seen := make(map[traceKey]int)
	var observeEvents atomic.Int64
	opts, err := (ClientConfig{
		Domain:     "example.test",
		DNSServers: []string{"192.0.2.53:53"},
		Hooks: observe.Hooks{
			Observe: func(context.Context, observe.Event) {
				observeEvents.Add(1)
			},
			Exchange: func(context.Context, observe.ExchangeEvent) {},
			Trace: func(_ context.Context, ev observe.TraceEvent) {
				mu.Lock()
				seen[traceKey{id: ev.Scope.ID, phase: ev.Phase}]++
				mu.Unlock()
			},
		},
	}).Build(kerberos.Options{
		Source:    kerberos.SourceKeytab,
		Keytab:    filepath.Join(t.TempDir(), "missing.keytab"),
		Principal: "svc@EXAMPLE.TEST",
		Realm:     "EXAMPLE.TEST",
	})
	if err != nil {
		t.Fatalf("ClientConfig.Build: %v", err)
	}
	// Leaf hooks must not pre-wrap Exchange/Trace because adclient.NewAD forwards
	// them from ADOptions.Hooks.
	if opts.Discovery.Hooks.Exchange != nil || opts.Discovery.Hooks.Trace != nil ||
		opts.Credentials.Hooks.Exchange != nil || opts.Credentials.Hooks.Trace != nil {
		t.Fatal("leaf hooks pre-wrapped Exchange/Trace before adclient.NewAD")
	}
	if opts.Discovery.Hooks.Observe == nil || opts.Credentials.Hooks.Observe == nil {
		t.Fatal("expected leaf hooks to inherit Observe")
	}

	opts.DNS.DNS.DialContext = func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unreachable")
	}
	owner, err := adclient.NewAD(opts)
	if err != nil {
		t.Fatalf("NewAD: %v", err)
	}
	defer func() { _ = owner.Close(t.Context()) }()

	_, _ = owner.Refresh(t.Context())
	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("expected at least one trace event")
	}
	for key, count := range seen {
		if count != 1 {
			t.Fatalf("duplicate trace event for %+v: count=%d", key, count)
		}
	}
	if observeEvents.Load() == 0 {
		t.Fatal("expected leaf Observe callback to receive events")
	}
}

func TestSummarizeDNSFailure(t *testing.T) {
	t.Parallel()

	if got := SummarizeDNSFailure(nil, "example.test", "EXAMPLE.TEST"); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}

	plain := errors.New("plain error")
	gotPlain := SummarizeDNSFailure(plain, "example.test", "EXAMPLE.TEST")
	var unexpectedSummary *DNSFailureSummary
	if !errors.Is(gotPlain, plain) || errors.As(gotPlain, &unexpectedSummary) {
		t.Fatalf("expected non-DNS error returned unchanged, got %v", gotPlain)
	}

	inner := &dns.Failure{
		Stage:  "exchange",
		Kind:   dnsmessage.TypeSRV,
		Server: netip.MustParseAddrPort("192.0.2.53:53"),
		Cause:  dns.ErrUnavailable,
	}
	wrapped := fmt.Errorf("discover KDC: %w", inner)
	summary := SummarizeDNSFailure(wrapped, "example.test", "EXAMPLE.TEST")
	var dnsSummary *DNSFailureSummary
	if !errors.As(summary, &dnsSummary) {
		t.Fatalf("expected *DNSFailureSummary, got %T", summary)
	}
	if !errors.Is(summary, dns.ErrUnavailable) {
		t.Fatal("expected Unwrap to preserve underlying sentinel error")
	}
	msg := summary.Error()
	for _, want := range []string{"domain=example.test", "realm=EXAMPLE.TEST", "query=SRV", "stage=exchange", "server=192.0.2.53:53"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("summary %q missing %q", msg, want)
		}
	}
}

func TestIsFatalFallbackError(t *testing.T) {
	t.Parallel()

	if IsFatalFallbackError(t.Context(), errors.New("recoverable auth failure")) {
		t.Fatal("expected generic error to allow fallback")
	}
	for _, fatalErr := range []error{
		context.Canceled,
		fmt.Errorf("wrapped: %w", kerberos.ErrClosed),
		fmt.Errorf("wrapped: %w", kerberos.ErrCapacity),
	} {
		if !IsFatalFallbackError(t.Context(), fatalErr) {
			t.Fatalf("expected %v to stop fallback", fatalErr)
		}
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if !IsFatalFallbackError(canceled, errors.New("other")) {
		t.Fatal("expected canceled context to stop fallback")
	}
	var nilCtx context.Context
	if IsFatalFallbackError(nilCtx, errors.New("other")) {
		t.Fatal("expected nil context with generic error not to stop fallback")
	}
}

func TestNewLogger(t *testing.T) {
	t.Parallel()

	if logger, err := NewLogger("off", "text", nil); err != nil || logger != nil {
		t.Fatalf("NewLogger(off) = (%v, %v), want (nil, nil)", logger, err)
	}
	for _, level := range []string{"debug", "info", "warn", "error"} {
		for _, format := range []string{"text", "json"} {
			logger, err := NewLogger(level, format, nil)
			if err != nil || logger == nil {
				t.Fatalf("NewLogger(%q, %q) = (%v, %v)", level, format, logger, err)
			}
		}
	}
	if _, err := NewLogger("trace", "text", nil); err == nil {
		t.Fatal("expected invalid log level to fail")
	}
	if _, err := NewLogger("info", "yaml", nil); err == nil {
		t.Fatal("expected invalid log format to fail")
	}
}
