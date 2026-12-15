package krbdiag

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

const (
	fixtureDomain = "example.test"
	fixtureSPN    = "ldap/dc.example.test"
)

func diagnosticFixtureConfig() string {
	const domain = "domain:\n  dns_domain: " + fixtureDomain + "\n"
	if runtime.GOOS == "windows" {
		return "runtime: {profile: windows_proxy}\n" + domain
	}
	return domain
}

func TestDiagnosticEntrypointAdmission(t *testing.T) {
	t.Parallel()

	const malformedMarker = "PRIVATE_MALFORMED_FIXTURE"
	missingIdentity := diagnosticFixtureConfig()
	if runtime.GOOS != "windows" {
		// On Linux, simple-bind credentials suppress the default Kerberos identity.
		// The Windows proxy profile has no such default and forbids simple-bind credentials.
		missingIdentity += "ldap:\n  bind_dn: cn=fixture\n  bind_password: synthetic-unused\n"
	}
	for _, mode := range []string{legacyMode, tgsMode} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			missingIdentityStage := "keytab and principal are required"
			if runtime.GOOS == "windows" && mode == legacyMode {
				missingIdentityStage = "invalid LDAP diagnostic configuration: windows_proxy runtime validation requires a provisioned keytab path"
			}
			for _, tt := range []struct {
				name, body, want string
				canceled         bool
			}{
				{name: "missing configuration", want: "failed to read config file"},
				{name: "malformed configuration", body: "domain: [" + malformedMarker, want: "invalid YAML or unknown fields"},
				{
					name: "missing Kerberos identity",
					body: missingIdentity,
					want: missingIdentityStage,
				},
				{name: "pre-canceled", want: "diagnostic canceled before configuration", canceled: true},
			} {
				t.Run(tt.name, func(t *testing.T) {
					t.Parallel()
					path := filepath.Join(t.TempDir(), "config.yaml")
					if tt.body != "" {
						writeEntrypointFixture(t, path, tt.body)
					}
					ctx, cancel := context.WithCancelCause(t.Context())
					defer cancel(nil)
					if tt.canceled {
						cancel(errors.New("stop before opening fixture"))
					}
					stderr := runEntrypointFailure(ctx, t, mode, path, fixtureSPN, unexpectedKDCDiscovery(t))
					if !strings.Contains(stderr, tt.want) || strings.Contains(stderr, malformedMarker) {
						t.Fatalf("want sanitized %q failure, stderr=%q", tt.want, stderr)
					}
					if tt.canceled && (!strings.Contains(stderr, "stop before opening fixture") ||
						strings.Contains(stderr, "Loading configuration")) {
						t.Fatalf("cancellation lost its cause or admitted configuration: %q", stderr)
					}
				})
			}
		})
	}
}

func TestDiagnosticEntrypointDiscovery(t *testing.T) {
	t.Parallel()

	for _, tt := range []struct {
		name, mode, spn, stage string
		domains                []string
		canceled               bool
	}{
		{
			name: "legacy joined lookup", mode: legacyMode, spn: fixtureSPN,
			stage: "failed to discover KDC:", domains: []string{fixtureDomain},
		},
		{
			name: "tgs joined lookup stops cross-realm discovery", mode: tgsMode, spn: fixtureSPN + "@OTHER.TEST",
			stage: "failed to discover KDC for example.test:", domains: []string{fixtureDomain},
		},
		{
			name: "tgs target lookup canceled", mode: tgsMode, spn: fixtureSPN + "@OTHER.TEST",
			stage: "failed to discover KDC for OTHER.TEST:", domains: []string{fixtureDomain, "other.test"},
			canceled: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			var domains []string
			discover := func(ctx context.Context, domain string) (string, error) {
				domains = append(domains, domain)
				if len(domains) < len(tt.domains) {
					return "127.0.0.1:49152", nil
				}
				if tt.canceled {
					cancel(errors.New("target lookup interrupted"))
					return "", diagnosticContextError(ctx)
				}
				return "", &net.DNSError{Err: "fixture DNS refusal", Name: domain}
			}
			stderr := runEntrypointFailure(ctx, t, tt.mode, entrypointKeytabConfig(t), tt.spn, discover)
			wantCause := "fixture DNS refusal"
			if tt.canceled {
				wantCause = "target lookup interrupted"
				if !strings.Contains(stderr, context.Canceled.Error()) {
					t.Fatalf("lost cancellation sentinel: %q", stderr)
				}
			}
			if !slices.Equal(domains, tt.domains) || !strings.Contains(stderr, tt.stage) ||
				!strings.Contains(stderr, wantCause) {
				t.Fatalf("discovery=%v, want %v and %q (%q); stderr=%q", domains, tt.domains, tt.stage, wantCause, stderr)
			}
		})
	}
}

func TestDiagnosticEntrypointKeytabFailureCleansConfig(t *testing.T) {
	// Temp directory selection is process-wide. These subtests must stay serial.
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	if os.TempDir() != dir {
		t.Fatalf("cannot isolate diagnostic temporary files: %q", os.TempDir())
	}
	for _, mode := range []string{legacyMode, tgsMode} {
		t.Run(mode, func(t *testing.T) {
			path := entrypointKeytabConfig(t)
			calls := 0
			discover := func(_ context.Context, domain string) (string, error) {
				calls++
				if domain != fixtureDomain {
					t.Fatalf("unexpected discovery domain: %q", domain)
				}
				return "127.0.0.1:49152", nil
			}
			stderr := runEntrypointFailure(t.Context(), t, mode, path, fixtureSPN, discover)
			if calls != 1 || !strings.Contains(stderr, "load keytab:") {
				t.Fatalf("want one discovery and local keytab failure: calls=%d stderr=%q", calls, stderr)
			}
			files, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				if strings.HasPrefix(file.Name(), "krb5-") {
					t.Errorf("temporary configuration was not cleaned up: %s", file.Name())
				}
			}
		})
	}
}

func unexpectedKDCDiscovery(t *testing.T) kdcDiscovery {
	t.Helper()
	return func(_ context.Context, domain string) (string, error) {
		t.Helper()
		t.Fatalf("unexpected KDC discovery: %q", domain)
		return "", errors.New("unexpected KDC discovery")
	}
}

func entrypointKeytabConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	keytab := filepath.Join(dir, "invalid.keytab")
	writeEntrypointFixture(t, keytab, "not a keytab")
	path := filepath.Join(dir, "config.yaml")
	body := fmt.Sprintf("%skerberos:\n  principal: fixture@EXAMPLE.TEST\n  keytab: %q\n", diagnosticFixtureConfig(), keytab)
	writeEntrypointFixture(t, path, body)
	return path
}

func writeEntrypointFixture(t *testing.T, path, data string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func runEntrypointFailure(
	ctx context.Context,
	t *testing.T,
	mode, path, spn string,
	discover kdcDiscovery,
) string {
	t.Helper()
	cmd := newDiagnosticCommand(nil, discover.legacy, discover.tgs)
	args := []string{mode, configFlag, path}
	if mode == tgsMode {
		args = append(args, spn)
	}
	var stdout, stderr bytes.Buffer
	cmd.SetArgs(args)
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	status := diagnosticExitCode(ctx, cmd)
	if status != 1 || stdout.Len() != 0 || stderr.Len() == 0 {
		t.Fatalf("want status 1 and stderr only: status=%d stdout=%q stderr=%q", status, &stdout, &stderr)
	}
	for _, forbidden := range []string{"Usage:", "[STEP 1]", "GSSAPI bind: OK", "[SUCCESS] TGS ticket acquired successfully"} {
		if strings.Contains(stderr.String(), forbidden) {
			t.Fatalf("unexpected %q in failed diagnostic: %q", forbidden, &stderr)
		}
	}
	return stderr.String()
}
