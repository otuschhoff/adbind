package kerberos

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/otuschhoff/adbind/ad/observe"
)

func TestScopedContextRetainsCredentialUntilDeleted(t *testing.T) {
	owner, _ := fixtureOwner(t, nil, &fixture{})
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	security, err := lease.NewSecurityContext(t.Context(), "host/dc.example.test@EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := security.DeleteSecContext(); err != nil {
			t.Error(err)
		}
	}()
	if err := security.RequireConfidentiality(); err != nil {
		t.Fatal(err)
	}
	lease.Release()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := owner.Close(canceled); !errors.Is(err, context.Canceled) {
		t.Fatal("GSSAPI setup reference disappeared", err)
	}
	if token, more, err := security.InitSecContext("host/dc.example.test@EXAMPLE.TEST", nil); err != nil || !more || len(token) == 0 {
		t.Fatal("closing credentials destroyed retained handshake", more, err)
	}
	if err := security.DeleteSecContext(); err != nil {
		t.Fatal(err)
	}
	if err := security.DeleteSecContext(); err != nil {
		t.Fatal("repeated context deletion", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityContextObservability(t *testing.T) {
	var mu sync.Mutex
	var logBuf bytes.Buffer
	var scEvents []observe.SecurityContextEvent
	var opEvents []observe.Event
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	owner, _ := fixtureOwner(t, func(opts *Options) {
		opts.Hooks = observe.Hooks{
			Logger: logger,
			Observe: func(_ context.Context, event observe.Event) {
				mu.Lock()
				defer mu.Unlock()
				opEvents = append(opEvents, event)
			},
			SecurityContext: func(_ context.Context, event observe.SecurityContextEvent) {
				mu.Lock()
				defer mu.Unlock()
				scEvents = append(scEvents, event)
			},
		}
	}, &fixture{})
	defer func() { _ = owner.Close(t.Context()) }()

	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()

	const spn = "ldap/dc.example.test@EXAMPLE.TEST"
	// First call: fresh TGS-REQ (cache_hit=false), with TLS state (tls_channel_binding=true).
	first, err := lease.NewSecurityContextWithTLS(t.Context(), spn, &tls.ConnectionState{})
	if err != nil {
		t.Fatal(err)
	}
	if deleteErr := first.DeleteSecContext(); deleteErr != nil {
		t.Fatal(deleteErr)
	}

	// Second call: cached service ticket (cache_hit=true), no TLS state (tls_channel_binding=false).
	second, err := lease.NewSecurityContextWithTLS(t.Context(), spn, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := second.DeleteSecContext(); err != nil {
		t.Fatal(err)
	}

	// Third call: failure (invalid empty SPN) -> outcome=failed, logged at WARN.
	if _, err := lease.NewSecurityContextWithTLS(t.Context(), "", nil); err == nil {
		t.Fatal("expected invalid SPN error")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(scEvents) != 3 {
		t.Fatalf("expected 3 SecurityContextEvent records, got %d: %+v", len(scEvents), scEvents)
	}
	if scEvents[0].TargetSPN != spn || !scEvents[0].TLSChannelBinding || scEvents[0].CacheHit ||
		scEvents[0].EnctypeID == 0 || scEvents[0].Enctype == "" || scEvents[0].Outcome != observe.Success {
		t.Fatalf("first security context event mismatch: %+v", scEvents[0])
	}
	if scEvents[1].TargetSPN != spn || scEvents[1].TLSChannelBinding || !scEvents[1].CacheHit ||
		scEvents[1].EnctypeID == 0 || scEvents[1].Enctype == "" || scEvents[1].Outcome != observe.Success {
		t.Fatalf("second security context event mismatch: %+v", scEvents[1])
	}
	if scEvents[2].Outcome != observe.Failed {
		t.Fatalf("third security context event mismatch: %+v", scEvents[2])
	}

	logs := logBuf.String()
	if !strings.Contains(logs, "component=gssapi") ||
		!strings.Contains(logs, "tls_channel_binding=true") ||
		!strings.Contains(logs, "cache_hit=false") ||
		!strings.Contains(logs, "cache_hit=true") ||
		!strings.Contains(logs, "level=WARN") {
		t.Fatalf("missing expected GSSAPI structured log fields:\n%s", logs)
	}
	if strings.Count(logs, "AD SDK security context completed") != 3 {
		t.Fatalf("expected 3 security context log lines:\n%s", logs)
	}
	// Verify backward-compatible Observe callback still received 3 security_context events.
	scOps := 0
	for _, ev := range opEvents {
		if ev.Operation == "security_context" {
			scOps++
		}
	}
	if scOps != 3 {
		t.Fatalf("expected 3 security_context Observe events, got %d", scOps)
	}
}
