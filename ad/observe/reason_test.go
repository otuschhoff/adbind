package observe

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReasonClassificationAndRedaction(t *testing.T) {
	t.Parallel()
	secretErr := errors.New("password=super-secret filter=(sAMAccountName=alice@example.test)")
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, ""},
		{"canceled", context.Canceled, ""},
		{"deadline", context.DeadlineExceeded, ""},
		{"unclassified secret error", secretErr, ""},
		{"explicit reason", WithReason(secretErr, "KDC_ERR_PREAUTH_FAILED"), "KDC_ERR_PREAUTH_FAILED"},
		{"tls hostname", x509.HostnameError{Host: "dc01.secret.test"}, "tls_hostname_mismatch"},
		{"tls unknown authority", x509.UnknownAuthorityError{}, "tls_unknown_authority"},
		{"tls expired", x509.CertificateInvalidError{Reason: x509.Expired}, "tls_certificate_expired"},
		{"tls invalid", x509.CertificateInvalidError{Reason: x509.NotAuthorizedToSign}, "tls_certificate_invalid"},
		{"tls record header", tls.RecordHeaderError{Msg: "secret-payload"}, "tls_record_header_error"},
		{"tls alert", tls.AlertError(42), "tls_alert"},
		{"permission denied", os.ErrPermission, "permission_denied"},
		{"connection refused", syscall.ECONNREFUSED, "connection_refused"},
		{"eof", io.ErrUnexpectedEOF, "eof"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := Reason(tc.err)
			if got != tc.want {
				t.Fatalf("Reason(%v) = %q, want %q", tc.err, got, tc.want)
			}
			if strings.Contains(got, "secret") || strings.Contains(got, "alice") {
				t.Fatalf("Reason leaked sensitive data: %q", got)
			}
		})
	}
}

func TestHooksSeverityComponentAndNoDuplicateLogs(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	base := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	parent := Hooks{Logger: base}
	// Derive leaf hooks with component tagging and exchange forwarding.
	leaf := (Hooks{}).InheritLogger(parent, "kerberos").WithDiagnostics(parent)
	// Re-tagging to a subcomponent must not duplicate the component attribute.
	gssapiLeaf := leaf.WithComponent("gssapi")

	leaf.Completed(t.Context(), "ccache_write_back", time.Now(), WithReason(errors.New("secret-path /tmp/alice"), "conflict"))
	leaf.Completed(t.Context(), "service_ticket", time.Now(), nil)
	leaf.Completed(t.Context(), "service_ticket", time.Now(), context.Canceled)
	leaf.Exchanged(t.Context(), ExchangeEvent{
		Protocol: "kerberos", Request: "AS-REQ", Server: "dc.example.test:88", Address: "192.0.2.1:88", Transport: "tcp",
	}, time.Now(), WithReason(errors.New("raw-secret"), "KDC_ERR_PREAUTH_FAILED"))
	gssapiLeaf.SecurityContextCompleted(t.Context(), SecurityContextEvent{
		TargetSPN: "ldap/dc.example.test@EXAMPLE.TEST", TLSChannelBinding: true, CacheHit: false,
		EnctypeID: 18, Enctype: "aes256-cts-hmac-sha1-96",
	}, time.Now(), nil)

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 log lines (no duplicates), got %d:\n%s", len(lines), buf.String())
	}
	// Line 0: failed ccache_write_back -> WARN with reason=conflict, component=kerberos, no secret.
	if !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "component=kerberos") ||
		!strings.Contains(lines[0], "reason=conflict") || strings.Contains(lines[0], "secret-path") {
		t.Fatalf("unexpected failed operation log: %s", lines[0])
	}
	// Line 1: success -> DEBUG.
	if !strings.Contains(lines[1], "level=DEBUG") || strings.Contains(lines[1], "reason=") {
		t.Fatalf("unexpected success log: %s", lines[1])
	}
	// Line 2: canceled -> DEBUG (not WARN).
	if !strings.Contains(lines[2], "level=DEBUG") || !strings.Contains(lines[2], "outcome=canceled") {
		t.Fatalf("unexpected canceled log: %s", lines[2])
	}
	// Line 3: failed exchange -> WARN, single line, reason=KDC_ERR_PREAUTH_FAILED, no raw-secret.
	if !strings.Contains(lines[3], "level=WARN") || !strings.Contains(lines[3], "reason=KDC_ERR_PREAUTH_FAILED") ||
		strings.Contains(lines[3], "raw-secret") {
		t.Fatalf("unexpected exchange log: %s", lines[3])
	}
	// Line 4: gssapi security context -> single component=gssapi (not component=kerberos component=gssapi).
	if strings.Count(lines[4], "component=") != 1 || !strings.Contains(lines[4], "component=gssapi") ||
		!strings.Contains(lines[4], "tls_channel_binding=true") || !strings.Contains(lines[4], "cache_hit=false") ||
		!strings.Contains(lines[4], "enctype=aes256-cts-hmac-sha1-96") {
		t.Fatalf("unexpected gssapi log: %s", lines[4])
	}
}

func TestWithExchangesSuppressesParentLoggerWhenLeafHasDifferentLogger(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	base := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	// Caller manually creates a derived leaf logger and also sets parent logger.
	leaf := Hooks{Logger: base.With("component", "kerberos")}
	parent := Hooks{Logger: base}
	combined := leaf.WithExchanges(parent)
	combined.Exchanged(t.Context(), ExchangeEvent{
		Protocol: "kerberos", Request: "TGS-REQ", Server: "dc.example.test:88", Transport: "tcp",
	}, time.Now(), nil)
	if count := strings.Count(buf.String(), "AD SDK exchange completed"); count != 1 {
		t.Fatalf("expected 1 exchange log, got %d:\n%s", count, buf.String())
	}
}

func TestTraceEventCarriesRedactedReason(t *testing.T) {
	t.Parallel()
	var completed TraceEvent
	hooks := Hooks{Trace: func(_ context.Context, event TraceEvent) {
		if event.Phase == TraceCompleted {
			completed = event
		}
	}}
	_, finish := hooks.StartOperation(t.Context(), "ldap_tls")
	finish(x509.UnknownAuthorityError{})
	if completed.Outcome != Failed || completed.Reason != "tls_unknown_authority" {
		t.Fatalf("expected tls_unknown_authority on TraceEvent, got %+v", completed)
	}
}
