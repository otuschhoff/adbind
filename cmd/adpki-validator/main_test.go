package main

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pki"
)

func TestParseConfig_DefaultsAndValidation(t *testing.T) {
	t.Parallel()

	raw := []byte(`
ca:
  host: corp1-pki-vs.corp.example.com
  name: SUBCA-CORP-01
ad:
  domain: corp.example.com
  keytab: /etc/adpki-validator/validator.keytab
policy:
  templates:
    - CORP-Linux-SPN-TLS
  allowed_domains:
    - corp.example.com
  verify_dns: true
`)
	cfg, err := ParseConfig(raw)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if cfg.CA.Level != "privacy" || cfg.CA.Auth != "krb5" {
		t.Errorf("unexpected CA defaults: auth=%q level=%q", cfg.CA.Auth, cfg.CA.Level)
	}
	if cfg.Poll.Interval != defaultPollInterval || cfg.Poll.BatchLimit != pki.DefaultValidatorBatchLimit {
		t.Errorf("unexpected poll defaults: %+v", cfg.Poll)
	}
	if !cfg.DenyInvalidEnabled() {
		t.Error("expected deny_invalid to default to true")
	}

	// Reject ca.level=connect
	badConnect := []byte(`
ca:
  level: connect
policy:
  templates: [CORP-Linux-SPN-TLS]
  allowed_domains: [corp.example.com]
`)
	if _, err := ParseConfig(badConnect); err == nil {
		t.Error("expected ParseConfig to reject ca.level=connect")
	}

	// Reject missing templates
	noTemplates := []byte(`
policy:
  allowed_domains: [corp.example.com]
`)
	if _, err := ParseConfig(noTemplates); err == nil {
		t.Error("expected ParseConfig to reject empty policy.templates")
	}
}

func TestMatchTemplateCNAndOID(t *testing.T) {
	t.Parallel()

	byName := map[string]pki.ADTemplateInfo{
		"corp-linux-spn-tls": {CN: "CORP-Linux-SPN-TLS", OID: "1.3.6.1.4.1.311.21.8.42"},
	}
	byOID := map[string]pki.ADTemplateInfo{
		"1.3.6.1.4.1.311.21.8.42": {CN: "CORP-Linux-SPN-TLS", OID: "1.3.6.1.4.1.311.21.8.42"},
	}

	got := matchTemplateCNAndOID([]string{"CORP-Linux-SPN-TLS"}, byName, byOID)
	want := []string{"CORP-Linux-SPN-TLS", "1.3.6.1.4.1.311.21.8.42"}
	if !slices.Equal(got, want) {
		t.Fatalf("matchTemplateCNAndOID = %v, want %v", got, want)
	}
}

type mockValidatorSession struct {
	process func(ctx context.Context) (pki.ValidationStats, error)
	closed  atomic.Int32
}

func (m *mockValidatorSession) ProcessOnce(ctx context.Context) (pki.ValidationStats, error) {
	return m.process(ctx)
}

func (m *mockValidatorSession) Close(_ context.Context) {
	m.closed.Add(1)
}

func TestDaemon_RunReconnectsAndStopsCleanly(t *testing.T) {
	t.Parallel()

	cfg := Config{
		Policy: PolicyConfig{
			Templates:      []string{"CORP-Linux-SPN-TLS"},
			AllowedDomains: []string{"corp.example.com"},
		},
		Poll: PollConfig{
			Interval:     5 * time.Millisecond,
			ErrorBackoff: 5 * time.Millisecond,
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var opens atomic.Int32
	var calls atomic.Int32
	var lastSess *mockValidatorSession

	daemon := newDaemonWithOpener(cfg, nil, func(_ context.Context) (validatorSession, error) {
		n := opens.Add(1)
		s := &mockValidatorSession{
			process: func(_ context.Context) (pki.ValidationStats, error) {
				c := calls.Add(1)
				if n == 1 && c == 1 {
					return pki.ValidationStats{}, errors.New("simulated RPC reset")
				}
				if c >= 2 {
					cancel()
				}
				return pki.ValidationStats{Scanned: 1, Approved: 1}, nil
			},
		}
		lastSess = s
		return s, nil
	})

	if err := daemon.Run(ctx); err != nil {
		t.Fatalf("Daemon.Run returned error: %v", err)
	}
	if opens.Load() < 2 {
		t.Errorf("expected reconnect (>=2 opens), got %d", opens.Load())
	}
	if lastSess == nil || lastSess.closed.Load() != 1 {
		t.Error("expected final session to be closed on shutdown")
	}
}
