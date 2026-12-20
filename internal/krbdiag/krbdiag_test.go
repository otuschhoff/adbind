package krbdiag

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	appconfig "github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

func TestDiagnosticCommand(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		args []string
		want string
		fail bool
	}{
		{name: "root-help", args: []string{"--help"}, want: "Kerberos diagnostics helper"},
		{name: "legacy-help", args: []string{"legacy-discovery", "--help"}, want: "--debug"},
		{name: "tgs-help", args: []string{"tgs", "--help"}, want: "tgs <spn>"},
		{name: "ccache-help", args: []string{"ccache", "--help"}, want: "--override"},
		{name: "missing-spn", args: []string{"tgs"}, want: "accepts 1 arg(s), received 0", fail: true},
		{name: "extra-spn", args: []string{"tgs", "ldap/a", "ldap/b"}, want: "accepts 1 arg(s), received 2", fail: true},
		{name: "unknown-command", args: []string{"not-a-command"}, want: "unknown command", fail: true},
		{name: "unknown-flag", args: []string{"--not-a-flag"}, want: "unknown flag", fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			command := newDiagnosticCommand(nil, runLegacyDiscovery, runTGS)
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetErr(&output)
			command.SetArgs(test.args)
			err := command.Execute()
			if test.fail {
				if err == nil || !strings.Contains(err.Error(), test.want) {
					t.Fatalf("command error=%v, want %q", err, test.want)
				}
				if output.Len() != 0 {
					t.Fatalf("silenced command emitted error/usage output: %q", output.String())
				}
				return
			}
			if err != nil || !strings.Contains(output.String(), test.want) {
				t.Fatalf("command output=%q error=%v, want %q without error", output.String(), err, test.want)
			}
		})
	}
}

func TestDiagnosticCanceledAdmission(t *testing.T) {
	t.Parallel()
	for _, entry := range []struct {
		name string
		run  func(context.Context, string) error
	}{
		{
			name: "legacy-handler",
			run: func(ctx context.Context, path string) error {
				ctx, progress := discardProgress(ctx)
				defer progress.cancel()
				_, err := runLegacyDiscovery(ctx, progress, path, false)
				return err
			},
		},
		{
			name: "tgs-handler",
			run: func(ctx context.Context, path string) error {
				ctx, progress := discardProgress(ctx)
				defer progress.cancel()
				_, err := runTGS(ctx, progress, path, "ldap/dc.example.test")
				return err
			},
		},
		{
			name: "legacy-command",
			run: func(ctx context.Context, path string) error {
				command := newDiagnosticCommand(nil, runLegacyDiscovery, runTGS)
				command.SetOut(io.Discard)
				command.SetErr(io.Discard)
				command.SetArgs([]string{"legacy-discovery", "--config", path})
				return command.ExecuteContext(ctx)
			},
		},
		{
			name: "tgs-command",
			run: func(ctx context.Context, path string) error {
				command := newDiagnosticCommand(nil, runLegacyDiscovery, runTGS)
				command.SetOut(io.Discard)
				command.SetErr(io.Discard)
				command.SetArgs([]string{"tgs", "ldap/dc.example.test", "--config", path})
				return command.ExecuteContext(ctx)
			},
		},
	} {
		t.Run(entry.name, func(t *testing.T) {
			t.Parallel()
			for _, test := range []struct {
				name        string
				makeContext func(*testing.T, error) context.Context
				sentinel    error
				customCause bool
			}{
				{
					name: "canceled", sentinel: context.Canceled,
					makeContext: func(t *testing.T, _ error) context.Context {
						ctx, cancel := context.WithCancel(t.Context())
						cancel()
						return ctx
					},
				},
				{
					name: "canceled-with-cause", sentinel: context.Canceled, customCause: true,
					makeContext: func(t *testing.T, cause error) context.Context {
						ctx, cancel := context.WithCancelCause(t.Context())
						cancel(cause)
						return ctx
					},
				},
				{
					name: "canceled-with-wrapped-sentinel", sentinel: context.Canceled, customCause: true,
					makeContext: func(t *testing.T, cause error) context.Context {
						ctx, cancel := context.WithCancelCause(t.Context())
						cancel(fmt.Errorf("synthetic cancellation: %w", errors.Join(context.Canceled, cause)))
						return ctx
					},
				},
				{
					name: "expired", sentinel: context.DeadlineExceeded,
					makeContext: func(t *testing.T, _ error) context.Context {
						ctx, cancel := context.WithDeadline(t.Context(), time.Unix(1, 0))
						t.Cleanup(cancel)
						return ctx
					},
				},
				{
					name: "expired-with-cause", sentinel: context.DeadlineExceeded, customCause: true,
					makeContext: func(t *testing.T, cause error) context.Context {
						ctx, cancel := context.WithDeadlineCause(t.Context(), time.Unix(1, 0), cause)
						t.Cleanup(cancel)
						return ctx
					},
				},
			} {
				t.Run(test.name, func(t *testing.T) {
					t.Parallel()
					cause := &os.PathError{Op: "cancel", Path: "synthetic-cancellation-owner", Err: os.ErrPermission}
					ctx := test.makeContext(t, cause)
					path := filepath.Join(t.TempDir(), "must-not-read.yaml")
					err := entry.run(ctx, path)
					if !errors.Is(err, test.sentinel) || errors.Is(err, os.ErrNotExist) {
						t.Fatalf("admission error=%v, want %v before configuration access", err, test.sentinel)
					}
					if !strings.HasPrefix(err.Error(), "diagnostic canceled before configuration: ") ||
						strings.Count(err.Error(), test.sentinel.Error()) != 1 || strings.Contains(err.Error(), path) {
						t.Fatalf("unexpected or duplicated cancellation context: %v", err)
					}
					if test.customCause {
						actual, ok := errors.AsType[*os.PathError](err)
						if !ok || actual != cause || !errors.Is(err, cause) || !errors.Is(err, os.ErrPermission) {
							t.Fatalf("admission lost its typed cancellation cause: %v", err)
						}
					}
				})
			}
		})
	}
}

func TestLoadDiagnosticConfiguration(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "config.yaml")
	keytabPath := filepath.Join(t.TempDir(), "fixture.keytab")
	body := diagnosticFixtureConfig() +
		fmt.Sprintf("kerberos:\n  keytab: %q\n  principal: fixture@EXAMPLE.TEST\n", keytabPath)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, progress := discardProgress(t.Context())
	defer progress.cancel()
	cfg, err := loadDiagnosticConfiguration(ctx, nil, progress, path)
	if err != nil {
		t.Fatalf("configuration load failed: %v", err)
	}
	if cfg == nil || cfg.Kerberos == nil {
		t.Fatal("configuration load omitted the supplied Kerberos configuration")
	}
	if cfg.Domain.DNSDomain != "example.test" || cfg.Kerberos.Keytab != keytabPath || cfg.Kerberos.Principal != "fixture@EXAMPLE.TEST" {
		t.Fatal("configuration loader changed the supplied domain or Kerberos fields")
	}
}

func TestDiagnosticConfigurationFailures(t *testing.T) {
	t.Parallel()
	for _, command := range []struct {
		name string
		run  func(context.Context, string) error
	}{
		{
			name: "legacy-discovery",
			run: func(ctx context.Context, path string) error {
				ctx, progress := discardProgress(ctx)
				defer progress.cancel()
				_, err := runLegacyDiscovery(ctx, progress, path, false)
				return err
			},
		},
		{
			name: "tgs",
			run: func(ctx context.Context, path string) error {
				ctx, progress := discardProgress(ctx)
				defer progress.cancel()
				_, err := runTGS(ctx, progress, path, "ldap/dc.example.test")
				return err
			},
		},
	} {
		t.Run(command.name, func(t *testing.T) {
			t.Parallel()
			for _, test := range []struct {
				name    string
				body    string
				missing bool
				want    string
			}{
				{name: "missing", missing: true},
				{
					name: "invalid-yaml",
					body: "protocol_version: [synthetic-sensitive-value",
					want: "failed to load configuration: failed to parse config file: invalid YAML or unknown fields",
				},
				{
					name: "invalid-type",
					body: "protocol_version: synthetic-sensitive-value\n",
					want: "failed to load configuration: failed to parse config file: invalid YAML or unknown fields",
				},
				{
					name: "multiple-documents",
					body: "domain:\n  dns_domain: example.test\n---\n{}\n",
					want: "failed to load configuration: config file must contain one YAML document",
				},
				{
					name: "oversized",
					body: strings.Repeat("#", (1<<20)+1),
					want: "failed to load configuration: failed to read config file: input must be a bounded regular file",
				},
			} {
				t.Run(test.name, func(t *testing.T) {
					t.Parallel()
					path := filepath.Join(t.TempDir(), "config.yaml")
					if !test.missing {
						if err := os.WriteFile(path, []byte(test.body), 0o600); err != nil {
							t.Fatal(err)
						}
					}
					err := command.run(t.Context(), path)
					if err == nil {
						t.Fatal("invalid configuration reported diagnostic success")
					}
					if strings.Contains(err.Error(), "synthetic-sensitive") {
						t.Fatalf("configuration error leaked its input: %v", err)
					}
					pathError, hasPathError := errors.AsType[*os.PathError](err)
					if !test.missing {
						if err.Error() != test.want || hasPathError || errors.Is(err, os.ErrNotExist) {
							t.Fatalf("wrong rejection: got %v, want %s without a filesystem cause", err, test.want)
						}
						return
					}
					if !errors.Is(err, os.ErrNotExist) || !hasPathError || pathError == nil {
						t.Fatalf("diagnostic lost its missing-configuration cause: %v", err)
					}
					if pathError.Path != path || pathError.Op != "open" {
						t.Fatalf("wrong configuration provenance: %+v", pathError)
					}
					want := "failed to load configuration: failed to read config file: open regular input: " + pathError.Error()
					if err.Error() != want {
						t.Fatalf("diagnostic error text changed: got %q, want %q", err, want)
					}
				})
			}
		})
	}
}

func TestLegacyLDAPBindPreparationFailures(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		server string
		debug  bool
		want   string
	}{
		{
			name: "unsupported-scheme", server: "https://dc.example.test",
			want: "prepare LDAP diagnostic endpoint: parse LDAP endpoint: " +
				"LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{
			name: "malformed-escape", server: "ldaps://dc%xx.example.test",
			want: "prepare LDAP diagnostic endpoint: parse LDAP endpoint: " +
				"LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{
			name: "userinfo", server: "ldaps://synthetic-sensitive@dc.example.test",
			want: "prepare LDAP diagnostic endpoint: parse LDAP endpoint: " +
				"LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{
			name: "missing-trust", server: "ldaps://127.0.0.1:636", debug: true,
			want: "prepare LDAP diagnostic TLS: LDAP TLS requires a validated server hostname",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cfg := &appconfig.Config{}
			cfg.LDAP.Server = test.server
			cfg.LDAP.UseTLS = true
			ctx, progress := discardProgress(t.Context())
			defer progress.cancel()
			err := progress.runLegacyLDAPBind(ctx, cfg, nil, []string{unreachableSPN}, test.debug)
			if err == nil || err.Error() != test.want {
				t.Fatalf("LDAP phase error=%v, want %q", err, test.want)
			}
			if errors.Unwrap(err) == nil {
				t.Fatalf("LDAP phase dropped the preparation cause: %v", err)
			}
			if cfg.LDAP.Server != test.server || !cfg.LDAP.UseTLS || cfg.LDAPTrust() != nil {
				t.Fatal("LDAP phase changed the configured endpoint or created default trust")
			}
			if strings.Contains(err.Error(), "synthetic-sensitive") {
				t.Fatalf("LDAP phase leaked rejected URL data: %v", err)
			}
		})
	}
}

func TestLegacyLDAPBindDiscoveryCancellation(t *testing.T) {
	t.Parallel()
	for _, transport := range []struct {
		name   string
		useTLS bool
	}{
		{name: "plain-port-default"},
		{name: "legacy-tls-port-default", useTLS: true},
	} {
		t.Run(transport.name, func(t *testing.T) {
			t.Parallel()
			cause := &os.PathError{Op: "cancel", Path: "LDAP-discovery-owner", Err: os.ErrPermission}
			ctx, cancel := context.WithCancelCause(t.Context())
			cancel(cause)
			cfg := &appconfig.Config{}
			cfg.Domain.DNSDomain = "example.test"
			cfg.LDAP.UseTLS = transport.useTLS
			runCtx, progress := discardProgress(ctx)
			defer progress.cancel()
			err := progress.runLegacyLDAPBind(runCtx, cfg, nil, []string{unreachableSPN}, false)
			if !errors.Is(err, context.Canceled) || !errors.Is(err, cause) || cfg.LDAP.Server != "" {
				t.Fatalf("LDAP phase did not preserve canceled discovery: %v", err)
			}
			_, canceled := errors.AsType[*diagnosticSRVCancellation](err)
			if !canceled {
				t.Fatalf("LDAP phase lost caller-cancellation classification: %v", err)
			}
		})
	}
}

func TestLegacyLDAPBindPinnedCancellation(t *testing.T) {
	t.Parallel()
	trust, err := adldap.NewTrust(adldap.TrustPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := (&appconfig.Config{}).WithLDAPTrust(trust)
	if cfg == nil {
		t.Fatal("configuration snapshot is nil")
	}
	cfg.LDAP.Server = "ldaps://dc.example.test"
	cause := &os.PathError{Op: "cancel", Path: "LDAP-dial-owner", Err: os.ErrPermission}
	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(cause)
	runCtx, progress := discardProgress(ctx)
	defer progress.cancel()
	err = progress.runLegacyLDAPBind(runCtx, cfg, nil, []string{unreachableSPN}, false)
	if err == nil || !errors.Is(err, context.Canceled) || !errors.Is(err, cause) ||
		!strings.HasPrefix(err.Error(), "failed to connect to protected LDAP: ") {
		t.Fatalf("pinned LDAP phase lost cancellation before dialing/binding: %v", err)
	}
}

type diagnosticLDAPDialer func(context.Context, string, string) (net.Conn, error)

func (dial diagnosticLDAPDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return dial(ctx, network, address)
}

func TestDialDiagnosticLDAPCancellation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		before   bool
		deadline bool
	}{
		{name: "pre-canceled", before: true},
		{name: "pre-expired", before: true, deadline: true},
		{name: "connect-canceled"},
		{name: "connect-deadline", deadline: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
				dialCause := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrClosed}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if test.deadline {
					delay := time.Second
					if test.before {
						delay = -time.Second
					}
					var stop context.CancelFunc
					ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(delay), cause)
					defer stop()
				} else if test.before {
					cancel(cause)
				}
				calls := 0
				dialer := diagnosticLDAPDialer(func(work context.Context, network, address string) (net.Conn, error) {
					calls++
					if network != "tcp" || address != "dc.example.test:636" {
						t.Errorf("dial target=%s %s", network, address)
					}
					if test.deadline {
						time.Sleep(time.Second)
						synctest.Wait()
					} else {
						cancel(cause)
					}
					if work.Err() == nil || !errors.Is(context.Cause(work), cause) {
						t.Errorf("dial did not receive caller cancellation: %v", work.Err())
					}
					return nil, dialCause
				})
				conn, socket, err := dialDiagnosticLDAP(ctx, "ldaps://dc.example.test",
					&tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12}, dialer)
				wantCalls := 1
				if test.before {
					wantCalls = 0
				}
				wantContext := context.Canceled
				if test.deadline {
					wantContext = context.DeadlineExceeded
				}
				if conn != nil || socket != nil || calls != wantCalls || !errors.Is(err, wantContext) || !errors.Is(err, cause) {
					t.Fatalf("canceled dial conn=%v calls=%d error=%v", conn, calls, err)
				}
				if !test.before && !errors.Is(err, dialCause) {
					t.Fatalf("canceled dial lost known transport cause: %v", err)
				}
			})
		})
	}
}

func TestDialDiagnosticLDAPRejection(t *testing.T) {
	t.Parallel()
	cause := &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrPermission}
	calls := 0
	dialer := diagnosticLDAPDialer(func(context.Context, string, string) (net.Conn, error) {
		calls++
		return nil, cause
	})
	conn, socket, err := dialDiagnosticLDAP(t.Context(), "ldaps://dc.example.test",
		&tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12}, dialer)
	if conn != nil || socket != nil || calls != 1 || !errors.Is(err, cause) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("live caller rejection conn=%v calls=%d error=%v", conn, calls, err)
	}
	want := "failed to connect to protected LDAP: open TLS-protected LDAP connection: " +
		"LDAP transport connect: " + cause.Error()
	if err.Error() != want {
		t.Fatalf("transport failure=%q, want %q", err.Error(), want)
	}
}

func TestDialDiagnosticLDAPStalledProtection(t *testing.T) {
	t.Parallel()
	for _, scheme := range []string{"ldap", "ldaps"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				client, peer := net.Pipe()
				defer func() {
					if err := errors.Join(client.Close(), peer.Close()); err != nil {
						t.Errorf("close diagnostic TLS fixture: %v", err)
					}
				}()
				cause := &os.PathError{Op: "cancel", Path: scheme + "-setup", Err: os.ErrPermission}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				drained := make(chan error, 1)
				go func() {
					var first [1]byte
					_, err := io.ReadFull(peer, first[:])
					cancel(cause)
					if err == nil {
						_, err = io.Copy(io.Discard, peer)
					}
					drained <- err
				}()
				calls := 0
				dialer := diagnosticLDAPDialer(func(context.Context, string, string) (net.Conn, error) {
					calls++
					return client, nil
				})
				started := time.Now()
				conn, socket, err := dialDiagnosticLDAP(ctx, scheme+"://dc.example.test",
					&tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12}, dialer)
				if peerErr := <-drained; peerErr != nil {
					t.Fatalf("diagnostic TLS peer: %v", peerErr)
				}
				if conn != nil || socket != nil || calls != 1 || !errors.Is(err, context.Canceled) || !errors.Is(err, cause) ||
					errors.Is(err, adldap.ErrProtection) || time.Since(started) != 0 {
					t.Fatalf("stalled setup conn=%v calls=%d elapsed=%v error=%v", conn, calls, time.Since(started), err)
				}
			})
		})
	}
}

func diagnosticTLSCertificate(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"dc.example.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(certificate)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}, roots
}

func TestDialDiagnosticLDAPVerifiedTLS(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		certificate, roots := diagnosticTLSCertificate(t)
		client, peer := net.Pipe()
		defer func() {
			if closeErr := errors.Join(client.Close(), peer.Close()); closeErr != nil {
				t.Errorf("close verified LDAP fixture: %v", closeErr)
			}
		}()
		drained := make(chan error, 1)
		go func() {
			server := tls.Server(peer, &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{certificate},
			})
			peerErr := server.Handshake()
			if peerErr == nil {
				_, peerErr = io.Copy(io.Discard, server)
			}
			drained <- peerErr
		}()
		calls := 0
		dialer := diagnosticLDAPDialer(func(context.Context, string, string) (net.Conn, error) {
			calls++
			return client, nil
		})
		conn, socket, err := dialDiagnosticLDAP(t.Context(), "ldaps://dc.example.test",
			&tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12, RootCAs: roots}, dialer)
		if conn != nil {
			err = errors.Join(err, conn.Close())
		} else if closeErr := client.Close(); closeErr != nil {
			t.Errorf("close rejected verified dial: %v", closeErr)
		}
		if peerErr := <-drained; peerErr != nil {
			t.Errorf("verified TLS peer: %v", peerErr)
		}
		if conn == nil || socket != client || err != nil || calls != 1 {
			t.Fatalf("verified dial conn=%v calls=%d error=%v", conn, calls, err)
		}
	})
}

func TestPrepareDiagnosticLDAPTLS(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		server   string
		wantHost string
		wantErr  string
	}{
		{name: "starttls", server: "ldap://dc.example.test", wantHost: "dc.example.test"},
		{name: "ldaps", server: "ldaps://dc.example.test:636", wantHost: "dc.example.test"},
		{name: "root-path", server: "ldap://dc.example.test/", wantHost: "dc.example.test"},
		{name: "trailing-dot", server: "ldap://dc.example.test.", wantHost: "dc.example.test."},
		{name: "ipv6", server: "ldaps://[2001:db8::1]:636", wantHost: "2001:db8::1"},
		{name: "minimum-port", server: "ldap://dc.example.test:1", wantHost: "dc.example.test"},
		{name: "maximum-port", server: "ldap://dc.example.test:65535", wantHost: "dc.example.test"},
		{name: "empty", wantErr: "LDAP endpoint must be an ldap/ldaps URL with only host and port"},
		{
			name: "unsupported-scheme", server: "https://dc.example.test",
			wantErr: "LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{
			name: "userinfo", server: "ldaps://synthetic-sensitive@dc.example.test",
			wantErr: "LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{
			name: "query", server: "ldap://dc.example.test?synthetic-sensitive",
			wantErr: "LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{
			name: "fragment", server: "ldap://dc.example.test#synthetic-sensitive",
			wantErr: "LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{
			name: "path", server: "ldap://dc.example.test/synthetic-sensitive",
			wantErr: "LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{
			name: "malformed-escape", server: "ldap://dc%synthetic-sensitive",
			wantErr: "LDAP endpoint must be an ldap/ldaps URL with only host and port",
		},
		{name: "zero-port", server: "ldap://dc.example.test:0", wantErr: "LDAP endpoint port must be 1-65535"},
		{name: "oversized-port", server: "ldap://dc.example.test:65536", wantErr: "LDAP endpoint port must be 1-65535"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			built := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: test.wantHost}
			config, err := prepareDiagnosticLDAPTLS(test.server, func(host string) (*tls.Config, error) {
				calls++
				if host != test.wantHost {
					t.Fatalf("TLS builder host=%q, want %q", host, test.wantHost)
				}
				return built, nil
			})
			if test.wantErr == "" {
				if err != nil || config != built || calls != 1 {
					t.Fatalf("TLS preparation: config=%p error=%v calls=%d", config, err, calls)
				}
				return
			}
			if config != nil || err == nil || calls != 0 {
				t.Fatalf("invalid endpoint reached TLS preparation: config=%p error=%v calls=%d", config, err, calls)
			}
			if want := "prepare LDAP diagnostic endpoint: parse LDAP endpoint: " + test.wantErr; err.Error() != want {
				t.Fatalf("endpoint failure=%q, want %q", err.Error(), want)
			}
			if cause := errors.Unwrap(errors.Unwrap(err)); cause == nil || cause.Error() != test.wantErr {
				t.Fatalf("endpoint failure lost its original cause: %v", err)
			}
			if strings.Contains(err.Error(), "synthetic-sensitive") {
				t.Fatalf("endpoint error echoed rejected URL data: %v", err)
			}
		})
	}
}

func TestPrepareDiagnosticLDAPTLSBuilderFailures(t *testing.T) {
	t.Parallel()
	cause := &os.PathError{Op: "open", Path: "synthetic-trust.pem", Err: os.ErrPermission}
	for _, test := range []struct {
		name    string
		config  *tls.Config
		failure error
	}{
		{name: "typed", failure: cause},
		{name: "wrapped", failure: fmt.Errorf("trust policy: %w", cause)},
		{name: "partial-result", config: &tls.Config{MinVersion: tls.VersionTLS12}, failure: cause},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			config, err := prepareDiagnosticLDAPTLS("ldaps://dc.example.test:636", func(host string) (*tls.Config, error) {
				calls++
				if host != "dc.example.test" {
					t.Fatalf("unexpected TLS host %q", host)
				}
				return test.config, test.failure
			})
			if config != nil || err == nil || calls != 1 {
				t.Fatalf("failed TLS preparation: config=%p error=%v calls=%d", config, err, calls)
			}
			if !errors.Is(err, test.failure) || !errors.Is(err, os.ErrPermission) {
				t.Fatalf("TLS preparation lost its original cause: %v", err)
			}
			pathCause, ok := errors.AsType[*os.PathError](err)
			if !ok || pathCause != cause {
				t.Fatalf("TLS preparation lost typed trust provenance: %v", err)
			}
			if want := "prepare LDAP diagnostic TLS: " + test.failure.Error(); err.Error() != want {
				t.Fatalf("TLS failure=%q, want %q", err.Error(), want)
			}
		})
	}
}

func TestPrepareDiagnosticLDAPTLSRequiresTrust(t *testing.T) {
	t.Parallel()
	var trust *adldap.Trust
	config, err := prepareDiagnosticLDAPTLS("ldaps://dc.example.test", trust.TLSConfig)
	if config != nil || err == nil {
		t.Fatalf("missing immutable trust was accepted: config=%p error=%v", config, err)
	}
	if want := "prepare LDAP diagnostic TLS: LDAP TLS requires a validated server hostname"; err.Error() != want {
		t.Fatalf("missing-trust failure=%q, want %q", err.Error(), want)
	}
}

func TestTrySPNCandidates(t *testing.T) {
	t.Parallel()
	attemptErr := errors.New("synthetic attempt failure")
	for _, failure := range []string{
		"GetServiceTicket failed for all SPN candidates",
		"GSSAPI bind failed for all SPN candidates",
	} {
		t.Run(failure, func(t *testing.T) {
			t.Parallel()
			for _, test := range []struct {
				name        string
				candidates  []string
				outcomes    []error
				wantSPN     string
				wantCalls   []string
				wantFailure bool
			}{
				{name: "nil-candidates", wantFailure: true},
				{name: "empty-candidates", candidates: []string{}, wantFailure: true},
				{
					name: "single-failure", candidates: []string{"a"}, outcomes: []error{attemptErr},
					wantCalls: []string{"a"}, wantFailure: true,
				},
				{
					name: "first-success", candidates: []string{"a", "must-not-try"}, outcomes: []error{nil},
					wantSPN: "a", wantCalls: []string{"a"},
				},
				{
					name: "later-success", candidates: []string{"a", "b", "must-not-try"}, outcomes: []error{attemptErr, nil},
					wantSPN: "b", wantCalls: []string{"a", "b"},
				},
				{
					name: "last-success", candidates: []string{"a", "b", "c"}, outcomes: []error{attemptErr, attemptErr, nil},
					wantSPN: "c", wantCalls: []string{"a", "b", "c"},
				},
				{
					name: "all-fail", candidates: []string{"a", "b"}, outcomes: []error{attemptErr, attemptErr},
					wantCalls: []string{"a", "b"}, wantFailure: true,
				},
				{
					name: "duplicate-candidates", candidates: []string{"a", "a", "must-not-try"}, outcomes: []error{attemptErr, nil},
					wantSPN: "a", wantCalls: []string{"a", "a"},
				},
				{
					name: "empty-candidate-success", candidates: []string{"", "must-not-try"}, outcomes: []error{nil},
					wantCalls: []string{""},
				},
			} {
				t.Run(test.name, func(t *testing.T) {
					t.Parallel()
					calls := []string{}
					before := slices.Clone(test.candidates)
					spn, err := trySPNCandidates(t.Context(), test.candidates, failure, func(candidate string) error {
						index := len(calls)
						calls = append(calls, candidate)
						if index >= len(test.outcomes) {
							t.Fatalf("unexpected replay or attempt after success: %v", calls)
						}
						return test.outcomes[index]
					})
					if spn != test.wantSPN || !slices.Equal(calls, test.wantCalls) {
						t.Fatalf("selection=%q calls=%v, want %q calls=%v", spn, calls, test.wantSPN, test.wantCalls)
					}
					if !slices.Equal(before, test.candidates) {
						t.Fatal("candidate selection mutated its input")
					}
					if (err != nil) != test.wantFailure {
						t.Fatalf("wrong selection outcome: %v", err)
					}
					if err != nil {
						want := failure
						details := []string{}
						for index, cause := range test.outcomes {
							details = append(details, fmt.Sprintf("SPN %q: %v", test.candidates[index], cause))
						}
						if len(details) != 0 {
							want += ": " + strings.Join(details, "\n")
						}
						if err.Error() != want {
							t.Fatalf("failure text=%q, want %q", err.Error(), want)
						}
					}
				})
			}
		})
	}
}

func TestTrySPNCandidatesCancellation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name      string
		before    bool
		expired   bool
		empty     bool
		cancelAt  int
		success   bool
		wantCalls int
	}{
		{name: "pre-canceled", before: true},
		{name: "pre-expired", expired: true},
		{name: "empty-canceled", before: true, empty: true},
		{name: "first-rejected", cancelAt: 1, wantCalls: 1},
		{name: "first-apparent-success", cancelAt: 1, success: true, wantCalls: 1},
		{name: "second-rejected", cancelAt: 2, wantCalls: 2},
		{name: "second-apparent-success", cancelAt: 2, success: true, wantCalls: 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
			rejection := &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: os.ErrPermission}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if test.before {
				cancel(cause)
			}
			if test.expired {
				var stop context.CancelFunc
				ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(-time.Second), cause)
				defer stop()
			}
			candidates := []string{"ldap/a", "ldap/a", "ldap/must-not-attempt"}
			if test.empty {
				candidates = nil
			}
			calls := 0
			selected, err := trySPNCandidates(ctx, candidates, "synthetic phase", func(string) error {
				calls++
				if calls == test.cancelAt {
					cancel(cause)
					if test.success {
						return nil
					}
				}
				return rejection
			})
			sentinel := context.Canceled
			if test.expired {
				sentinel = context.DeadlineExceeded
			}
			if selected != "" || calls != test.wantCalls || !errors.Is(err, sentinel) || !errors.Is(err, cause) {
				t.Fatalf("canceled selection=%q calls=%d error=%v", selected, calls, err)
			}
			if calls > 0 && (!test.success || calls > 1) && !errors.Is(err, rejection) {
				t.Fatalf("canceled selection dropped known rejection: %v", err)
			}
		})
	}
}

func TestDiagnosticLoginBoundaries(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		before   bool
		during   bool
		deadline bool
		fail     bool
	}{
		{name: "pre-canceled", before: true},
		{name: "pre-expired", before: true, deadline: true},
		{name: "canceled-success", during: true},
		{name: "canceled-failure", during: true, fail: true},
		{name: "deadline-success", during: true, deadline: true},
		{name: "live-success"},
		{name: "live-failure", fail: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
				loginCause := &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if test.deadline {
					delay := time.Second
					if test.before {
						delay = -time.Second
					}
					var stop context.CancelFunc
					ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(delay), cause)
					defer stop()
				} else if test.before {
					cancel(cause)
				}
				calls := 0
				err := diagnosticLogin(ctx, func() error {
					calls++
					if test.during {
						if test.deadline {
							time.Sleep(time.Second)
							synctest.Wait()
						} else {
							cancel(cause)
						}
					}
					if test.fail {
						return loginCause
					}
					return nil
				})
				wantCalls := 1
				if test.before {
					wantCalls = 0
				}
				if calls != wantCalls {
					t.Fatalf("Login calls=%d, want %d", calls, wantCalls)
				}
				if test.before || test.during {
					sentinel := context.Canceled
					if test.deadline {
						sentinel = context.DeadlineExceeded
					}
					if !errors.Is(err, sentinel) || !errors.Is(err, cause) {
						t.Fatalf("Login boundary lost cancellation: %v", err)
					}
				} else if (err != nil) != test.fail {
					t.Fatalf("live Login result=%v", err)
				}
				if test.fail && !errors.Is(err, loginCause) {
					t.Fatalf("Login boundary dropped transport failure: %v", err)
				}
			})
		})
	}
}

func TestDiagnosticLoginCancellationWaitsForLogin(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		cause := &os.PathError{Op: "cancel", Path: "pending-login", Err: os.ErrPermission}
		loginErr := &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF}
		entered, release := make(chan struct{}), make(chan struct{})
		result := make(chan error, 1)
		loginCalls, ticketCalls := 0, 0
		go func() {
			err := diagnosticLogin(ctx, func() error {
				loginCalls++
				close(entered)
				<-release
				return loginErr
			})
			if err == nil {
				_, _, err = diagnosticServiceTicket(ctx, "ldap/must-not-attempt", func(string) (messages.Ticket, types.EncryptionKey, error) {
					ticketCalls++
					return messages.Ticket{}, types.EncryptionKey{}, nil
				})
			}
			result <- err
		}()
		<-entered
		cancel(cause)
		synctest.Wait()
		select {
		case err := <-result:
			t.Errorf("returned before synchronous Login completed: %v", err)
		default:
		}
		close(release)
		err := <-result
		if loginCalls != 1 || ticketCalls != 0 || !errors.Is(err, cause) ||
			!errors.Is(err, context.Canceled) || !errors.Is(err, loginErr) {
			t.Fatalf("Login calls=%d ticket calls=%d error=%v", loginCalls, ticketCalls, err)
		}
	})
}
