package adctl

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pki"
)

func TestResolvePKIEnrollMethods(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		preferred string
		want      []string
		wantErr   bool
	}{
		{preferred: "", want: []string{"wcce", "icpr"}},
		{preferred: "wcce", want: []string{"wcce", "icpr"}},
		{preferred: "WCCE", want: []string{"wcce", "icpr"}},
		{preferred: "icpr", want: []string{"icpr", "wcce"}},
		{preferred: " ICPR ", want: []string{"icpr", "wcce"}},
		{preferred: "xcep", wantErr: true},
	} {
		got, err := resolvePKIEnrollMethods(tc.preferred)
		if (err != nil) != tc.wantErr {
			t.Fatalf("resolvePKIEnrollMethods(%q) err=%v, wantErr=%t", tc.preferred, err, tc.wantErr)
		}
		if !tc.wantErr && !slices.Equal(got, tc.want) {
			t.Fatalf("resolvePKIEnrollMethods(%q) = %v, want %v", tc.preferred, got, tc.want)
		}
	}
}

func TestLoadAndApplyPKIEnrollFileConfig(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	standalonePath := filepath.Join(dir, "enroll.yaml")
	standaloneYAML := `
method: icpr
template: LinuxServer
aliases:
  - portal
  - app.example.com
dns:
  - host01.example.com
renew_before: 48h
if_needed: true
`
	if err := os.WriteFile(standalonePath, []byte(standaloneYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	fc, err := loadPKIEnrollFileConfig(standalonePath)
	if err != nil {
		t.Fatalf("loadPKIEnrollFileConfig(standalone): %v", err)
	}
	if fc.Method != "icpr" || fc.Template != "LinuxServer" || !slices.Equal(fc.Aliases, []string{"portal", "app.example.com"}) {
		t.Fatalf("unexpected standalone config: %+v", fc)
	}

	wrappedPath := filepath.Join(dir, "adbind-wrapped.yaml")
	wrappedYAML := `
pki:
  enroll:
    method: wcce
    template: WrappedTemplate
    aliases:
      - web
`
	if writeErr := os.WriteFile(wrappedPath, []byte(wrappedYAML), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	wrapped, err := loadPKIEnrollFileConfig(wrappedPath)
	if err != nil {
		t.Fatalf("loadPKIEnrollFileConfig(wrapped): %v", err)
	}
	if wrapped.Template != "WrappedTemplate" || !slices.Equal(wrapped.Aliases, []string{"web"}) {
		t.Fatalf("unexpected wrapped config: %+v", wrapped)
	}

	// Verify CLI flag precedence for scalars and merging for aliases.
	cfg := &pkiConfig{}
	cmd := newPKIEnrollCmd(cfg)
	if err := cmd.ParseFlags([]string{"--method", "wcce", "--alias", "cli-alias"}); err != nil {
		t.Fatalf("ParseFlags: %v", err)
	}
	opts := pkiEnrollCommandOptions{
		method: "wcce",
		spec:   pki.CSRSpec{Aliases: []string{"cli-alias"}},
	}
	if err := applyPKIEnrollFileConfig(cmd, cfg, &opts, fc); err != nil {
		t.Fatalf("applyPKIEnrollFileConfig: %v", err)
	}
	if opts.method != "wcce" {
		t.Fatalf("CLI --method should override config file, got %q", opts.method)
	}
	if opts.template != "LinuxServer" {
		t.Fatalf("template from config = %q, want LinuxServer", opts.template)
	}
	if !opts.auto.ifNeeded || opts.auto.renewBefore != 48*time.Hour {
		t.Fatalf("auto options from config not applied: %+v", opts.auto)
	}
	wantAliases := []string{"portal", "app.example.com", "cli-alias"}
	if !slices.Equal(opts.spec.Aliases, wantAliases) {
		t.Fatalf("merged aliases = %v, want %v", opts.spec.Aliases, wantAliases)
	}
}

func TestExecutePKIEnrollWithFallback(t *testing.T) {
	t.Parallel()

	baseSpec := pki.NormalizeCSRSpec(pki.CSRSpec{
		DNSNames: []string{"host01.example.com", "spn-alias.example.com"},
		Aliases:  []string{"cfg-alias", "cli-alias.example.com"},
		KeyType:  "ecdsa",
		KeyBits:  pki.DefaultECDSABits,
	}, "host01.example.com", "example.com")

	baseOpts := pkiEnrollCommandOptions{
		template: "WebServer",
		spec:     baseSpec,
	}

	t.Run("preferred succeeds without fallback and CSR includes AD SPNs plus custom aliases", func(t *testing.T) {
		t.Parallel()
		var tried []string
		var gotDNS []string
		cmd := &cobra.Command{}
		var stdout, stderr bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)

		opener := func(_ context.Context, method string) (*pkiEnrollMethodClient, error) {
			tried = append(tried, method)
			return &pkiEnrollMethodClient{
				name: method,
				submit: func(_ context.Context, _ string, csrDER []byte) (pki.EnrollResult, error) {
					csr, err := x509.ParseCertificateRequest(csrDER)
					if err != nil {
						return pki.EnrollResult{}, err
					}
					gotDNS = csr.DNSNames
					return pki.EnrollResult{RequestID: 10, Disposition: pki.CRDispIssued}, nil
				},
				close: func(context.Context) {},
			}, nil
		}

		err := executePKIEnrollWithFallback(t.Context(), cmd, []string{"wcce", "icpr"}, opener, baseOpts, baseSpec)
		if err != nil {
			t.Fatalf("executePKIEnrollWithFallback failed: %v", err)
		}
		if !slices.Equal(tried, []string{"wcce"}) {
			t.Fatalf("tried = %v, want [wcce]", tried)
		}
		wantDNS := []string{
			"host01.example.com",
			"spn-alias.example.com",
			"cfg-alias.example.com",
			"cli-alias.example.com",
		}
		if !slices.Equal(gotDNS, wantDNS) {
			t.Fatalf("CSR DNS SANs = %v, want %v", gotDNS, wantDNS)
		}
	})

	t.Run("preferred open failure falls back to secondary method", func(t *testing.T) {
		t.Parallel()
		var tried []string
		cmd := &cobra.Command{}
		var stdout, stderr bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)

		opener := func(_ context.Context, method string) (*pkiEnrollMethodClient, error) {
			tried = append(tried, method)
			if method == "wcce" {
				return nil, errors.New("port 135 unreachable")
			}
			return &pkiEnrollMethodClient{
				name: method,
				submit: func(_ context.Context, _ string, _ []byte) (pki.EnrollResult, error) {
					return pki.EnrollResult{RequestID: 20, Disposition: pki.CRDispIssued}, nil
				},
				close: func(context.Context) {},
			}, nil
		}

		err := executePKIEnrollWithFallback(t.Context(), cmd, []string{"wcce", "icpr"}, opener, baseOpts, baseSpec)
		if err != nil {
			t.Fatalf("expected fallback to succeed, got: %v", err)
		}
		if !slices.Equal(tried, []string{"wcce", "icpr"}) {
			t.Fatalf("tried = %v, want [wcce icpr]", tried)
		}
		if !strings.Contains(stderr.String(), "falling back to icpr") {
			t.Fatalf("expected fallback warning on stderr, got %q", stderr.String())
		}
	})

	t.Run("all methods failing returns combined error", func(t *testing.T) {
		t.Parallel()
		cmd := &cobra.Command{}
		var stdout, stderr bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)

		opener := func(_ context.Context, method string) (*pkiEnrollMethodClient, error) {
			return nil, errors.New(method + " transport failed")
		}

		err := executePKIEnrollWithFallback(t.Context(), cmd, []string{"icpr", "wcce"}, opener, baseOpts, baseSpec)
		if err == nil || !strings.Contains(err.Error(), "icpr transport failed") || !strings.Contains(err.Error(), "wcce transport failed") {
			t.Fatalf("expected combined error with both methods, got: %v", err)
		}
	})

	t.Run("pending disposition does not fall back to duplicate request", func(t *testing.T) {
		t.Parallel()
		var tried []string
		cmd := &cobra.Command{}
		var stdout, stderr bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)

		opener := func(_ context.Context, method string) (*pkiEnrollMethodClient, error) {
			tried = append(tried, method)
			return &pkiEnrollMethodClient{
				name: method,
				submit: func(_ context.Context, _ string, _ []byte) (pki.EnrollResult, error) {
					return pki.EnrollResult{RequestID: 99, Disposition: pki.CRDispUnderSubmission}, nil
				},
				close: func(context.Context) {},
			}, nil
		}

		err := executePKIEnrollWithFallback(t.Context(), cmd, []string{"wcce", "icpr"}, opener, baseOpts, baseSpec)
		if err != nil {
			t.Fatalf("unexpected error on pending request: %v", err)
		}
		if !slices.Equal(tried, []string{"wcce"}) {
			t.Fatalf("pending request must not fall back, tried = %v", tried)
		}
	})

	t.Run("canceled context stops before trying fallback", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		var tried []string
		cmd := &cobra.Command{}
		var stdout, stderr bytes.Buffer
		cmd.SetOut(&stdout)
		cmd.SetErr(&stderr)

		opener := func(_ context.Context, method string) (*pkiEnrollMethodClient, error) {
			tried = append(tried, method)
			cancel()
			return nil, context.Canceled
		}

		err := executePKIEnrollWithFallback(ctx, cmd, []string{"wcce", "icpr"}, opener, baseOpts, baseSpec)
		if !errors.Is(err, context.Canceled) || !slices.Equal(tried, []string{"wcce"}) {
			t.Fatalf("expected cancellation to stop fallback: err=%v tried=%v", err, tried)
		}
	})
}

func TestLoadPKIEnrollFileConfigRejectsUnknownField(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "typo.yaml")
	if err := os.WriteFile(path, []byte("template: LinuxServer\nallowd_services: [HTTP]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPKIEnrollFileConfig(path); err == nil {
		t.Fatal("expected unknown YAML field to fail")
	}
}

func TestPrepareTopLevelPKIEnrollOptionsRejectsNonPositiveWaitBounds(t *testing.T) {
	t.Parallel()

	cfg := &pkiConfig{}
	cmd := newPKIEnrollCmd(cfg)
	opts := pkiEnrollCommandOptions{
		template: "LinuxServer",
		method:   pkiMethodWCCE,
		auto:     wcceAutoEnrollOptions{wait: true, pollInterval: -time.Second, waitTimeout: time.Minute},
	}
	if _, err := prepareTopLevelPKIEnrollOptions(cmd, cfg, &opts); err == nil {
		t.Fatal("expected negative --poll-interval to fail")
	}
	opts.auto.pollInterval = time.Second
	opts.auto.waitTimeout = 0
	if _, err := prepareTopLevelPKIEnrollOptions(cmd, cfg, &opts); err == nil {
		t.Fatal("expected zero --wait-timeout to fail")
	}
}
