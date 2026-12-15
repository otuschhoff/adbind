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

	"golang.org/x/net/dns/dnsmessage"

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

func TestReportDiagnosticResult(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		before   bool
		deadline bool
		during   bool
		failed   bool
		short    bool
	}{
		{name: "pre-canceled", before: true},
		{name: "pre-expired", before: true, deadline: true},
		{name: "live-report"},
		{name: "canceled-during-report", during: true},
		{name: "failed-write", failed: true},
		{name: "short-write", short: true},
		{name: "canceled-and-failed-write", during: true, failed: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if test.deadline {
				var stop context.CancelFunc
				ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(-time.Second), cause)
				defer stop()
			} else if test.before {
				cancel(cause)
			}
			calls := 0
			writeFailure := &os.PathError{Op: "write", Path: "diagnostic-stderr", Err: io.ErrClosedPipe}
			out := reportWriterFunc(func(p []byte) (int, error) {
				calls++
				if test.during {
					cancel(cause)
				}
				switch {
				case test.failed:
					return 0, writeFailure
				case test.short:
					return len(p) - 1, nil
				default:
					return len(p), nil
				}
			})
			err := reportDiagnosticResult(ctx, out, "fixture\n")
			wantCalls := 1
			if test.before {
				wantCalls = 0
			}
			if calls != wantCalls {
				t.Fatalf("report calls=%d, want %d", calls, wantCalls)
			}
			if test.before || test.during {
				sentinel := context.Canceled
				if test.deadline {
					sentinel = context.DeadlineExceeded
				}
				if !errors.Is(err, sentinel) || !errors.Is(err, cause) {
					t.Fatalf("report boundary lost caller cancellation: %v", err)
				}
			}
			switch {
			case test.failed && !errors.Is(err, writeFailure):
				t.Fatalf("report discarded the write failure: %v", err)
			case test.short && !errors.Is(err, io.ErrShortWrite):
				t.Fatalf("report accepted a short write: %v", err)
			case !test.failed && !test.short && !test.before && !test.during && err != nil:
				t.Fatalf("live report failed: %v", err)
			}
		})
	}
}

func TestDiagnosticServiceTicketBoundaries(t *testing.T) {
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
				ticketCause := &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF}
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
				keyBytes := []byte{0, 0xff}
				ticket, key, err := diagnosticServiceTicket(ctx, "ldap/dc", func(spn string) (messages.Ticket, types.EncryptionKey, error) {
					calls++
					if spn != "ldap/dc" {
						t.Errorf("ticket SPN=%q", spn)
					}
					if test.during {
						if test.deadline {
							time.Sleep(time.Second)
							synctest.Wait()
						} else {
							cancel(cause)
						}
					}
					var acquireErr error
					if test.fail {
						acquireErr = ticketCause
					}
					var ticket messages.Ticket
					ticket.Realm = "TEST"
					return ticket, types.EncryptionKey{KeyType: 18, KeyValue: keyBytes}, acquireErr
				})
				wantCalls := 1
				if test.before {
					wantCalls = 0
				}
				if calls != wantCalls {
					t.Fatalf("ticket calls=%d, want %d", calls, wantCalls)
				}
				if test.before || test.during {
					sentinel := context.Canceled
					if test.deadline {
						sentinel = context.DeadlineExceeded
					}
					if !errors.Is(err, sentinel) || !errors.Is(err, cause) {
						t.Fatalf("ticket boundary lost cancellation: %v", err)
					}
				} else if (err != nil) != test.fail {
					t.Fatalf("live ticket result=%v", err)
				}
				if test.fail && !errors.Is(err, ticketCause) {
					t.Fatalf("ticket boundary dropped transport failure: %v", err)
				}
				if test.before || test.during {
					if ticket.Realm != "" || key.KeyType != 0 || key.KeyValue != nil {
						t.Fatal("canceled ticket boundary published acquired values")
					}
				} else if ticket.Realm != "TEST" || key.KeyType != 18 || !bytes.Equal(key.KeyValue, keyBytes) {
					t.Fatal("ticket boundary changed acquired values")
				}
				if !bytes.Equal(keyBytes, []byte{0, 0xff}) {
					t.Fatal("ticket boundary mutated the borrowed key")
				}
			})
		})
	}
}

func TestTrySPNCandidateCausesAndCleanup(t *testing.T) {
	t.Parallel()
	networkErr := &net.OpError{
		Op:   "read",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 88},
		Err:  context.DeadlineExceeded,
	}
	rejection := errors.New("synthetic authentication rejection")
	ldapErr := &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: rejection}
	candidates := []string{"ldap/a@REALM", "ldap/a@REALM", "ldap/quoted\"\n@REALM"}
	causes := []error{fmt.Errorf("ticket: %w", networkErr), fmt.Errorf("bind: %w", ldapErr), networkErr}
	calls := []string{}
	spn, operationErr := trySPNCandidates(t.Context(), candidates, "synthetic phase failure", func(candidate string) error {
		index := len(calls)
		calls = append(calls, candidate)
		if index >= len(causes) {
			t.Fatalf("candidate failure replayed an operation: %v", calls)
		}
		return causes[index]
	})
	if spn != "" || operationErr == nil || !slices.Equal(calls, candidates) {
		t.Fatalf("failed selection=%q error=%v calls=%v", spn, operationErr, calls)
	}
	for _, cause := range causes {
		if !errors.Is(operationErr, cause) {
			t.Fatalf("candidate aggregation lost cause %v: %v", cause, operationErr)
		}
	}
	closeCalls := 0
	closeErr := errors.New("synthetic connection close failure")
	result := finishLDAPDiagnostic(diagnosticCloseFunc(func() error {
		closeCalls++
		return closeErr
	}), operationErr)
	cleanupErr := &os.PathError{Op: "remove", Path: "synthetic-krb5.conf", Err: os.ErrPermission}
	result = errors.Join(result, cleanupErr)
	if closeCalls != 1 || !slices.Equal(calls, candidates) {
		t.Fatalf("cleanup retried an attempt or close: attempts=%v closes=%d", calls, closeCalls)
	}
	for _, cause := range []error{operationErr, networkErr, ldapErr, rejection, closeErr, cleanupErr, os.ErrPermission} {
		if !errors.Is(result, cause) {
			t.Fatalf("cleanup lost a candidate/cleanup cause %v: %v", cause, result)
		}
	}
	networkCause, hasNetworkCause := errors.AsType[*net.OpError](result)
	if !hasNetworkCause || networkCause != networkErr || !errors.Is(result, context.DeadlineExceeded) {
		t.Fatalf("typed network provenance lost after cleanup: %v", result)
	}
	ldapCause, hasLDAPCause := errors.AsType[*ldap.Error](result)
	if !hasLDAPCause || ldapCause != ldapErr {
		t.Fatalf("typed LDAP rejection lost after cleanup: %v", result)
	}
	wantDetails := []string{}
	for index, cause := range causes {
		wantDetails = append(wantDetails, fmt.Sprintf("SPN %q: %v", candidates[index], cause))
	}
	if want := "synthetic phase failure: " + strings.Join(wantDetails, "\n"); operationErr.Error() != want {
		t.Fatalf("candidate context/order changed: got %q, want %q", operationErr.Error(), want)
	}
}

type diagnosticCloseFunc func() error

func (closeConnection diagnosticCloseFunc) Close() error { return closeConnection() }

func TestRunDiagnosticLDAPSession(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name        string
		before      bool
		during      bool
		duringClose bool
		expired     bool
		operation   bool
		closeFail   bool
		abortFail   bool
	}{
		{name: "success"},
		{name: "operation-failure", operation: true},
		{name: "close-failure", closeFail: true},
		{name: "pre-canceled", before: true},
		{name: "pre-expired", before: true, expired: true},
		{name: "canceled-apparent-success", during: true},
		{name: "canceled-rejection", during: true, operation: true},
		{name: "canceled-all-causes", during: true, operation: true, closeFail: true, abortFail: true},
		{name: "canceled-during-cleanup", duringClose: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
				operationErr := &ldap.Error{ResultCode: ldap.LDAPResultInvalidCredentials, Err: os.ErrPermission}
				closeErr := &net.OpError{Op: "close", Net: "tcp", Err: io.ErrUnexpectedEOF}
				abortErr := &os.PathError{Op: "close", Path: "physical-socket", Err: os.ErrPermission}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				if test.before {
					if test.expired {
						var stop context.CancelFunc
						ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(-time.Second), cause)
						defer stop()
					} else {
						cancel(cause)
					}
				}
				closeCalls, abortCalls, attemptCalls := 0, 0, 0
				var events []string
				conn := diagnosticCloseFunc(func() error {
					closeCalls++
					events = append(events, "ldap-close")
					if test.duringClose {
						cancel(cause)
					}
					if test.closeFail {
						return closeErr
					}
					return nil
				})
				socket := diagnosticCloseFunc(func() error {
					abortCalls++
					events = append(events, "socket-abort")
					if test.abortFail {
						return abortErr
					}
					return nil
				})
				result := runDiagnosticLDAPSession(ctx, conn, socket, func() error {
					attemptCalls++
					events = append(events, "attempt")
					if test.during {
						cancel(cause)
						synctest.Wait()
					}
					if test.operation {
						return operationErr
					}
					return nil
				})
				wantAttempts, wantAborts := 1, 0
				wantEvents := []string{"attempt", "ldap-close"}
				if test.before {
					wantAttempts = 0
					wantEvents = []string{"ldap-close"}
				} else if test.during {
					wantAborts = 1
					wantEvents = []string{"attempt", "socket-abort", "ldap-close"}
				}
				if closeCalls != 1 || abortCalls != wantAborts || attemptCalls != wantAttempts || !slices.Equal(events, wantEvents) {
					t.Fatalf("session attempts=%d aborts=%d closes=%d events=%v", attemptCalls, abortCalls, closeCalls, events)
				}
				if test.before || test.during || test.duringClose {
					sentinel := context.Canceled
					if test.expired {
						sentinel = context.DeadlineExceeded
					}
					if !errors.Is(result, sentinel) || !errors.Is(result, cause) {
						t.Fatalf("session lost caller cancellation: %v", result)
					}
				} else if !test.operation && !test.closeFail && result != nil {
					t.Fatalf("successful session failed: %v", result)
				}
				for _, known := range []struct {
					present bool
					err     error
				}{{test.operation, operationErr}, {test.closeFail, closeErr}, {test.abortFail, abortErr}} {
					if known.present && !errors.Is(result, known.err) {
						t.Fatalf("session dropped known cause %v: %v", known.err, result)
					}
				}
				cancel(cause)
				synctest.Wait()
				if abortCalls != wantAborts || closeCalls != 1 {
					t.Fatal("session callback survived return")
				}
			})
		})
	}
}

func TestRunDiagnosticLDAPSessionJoinsAbort(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		cause := &os.PathError{Op: "cancel", Path: "joined-abort", Err: os.ErrPermission}
		closeErr := &net.OpError{Op: "close", Net: "tcp", Err: io.ErrUnexpectedEOF}
		entered, release := make(chan struct{}), make(chan struct{})
		result := make(chan error, 1)
		closeCalls := 0
		go func() {
			result <- runDiagnosticLDAPSession(ctx, diagnosticCloseFunc(func() error {
				closeCalls++
				return nil
			}), diagnosticCloseFunc(func() error {
				close(entered)
				<-release
				return closeErr
			}), func() error {
				<-entered
				return nil
			})
		}()
		synctest.Wait()
		cancel(cause)
		<-entered
		synctest.Wait()
		select {
		case err := <-result:
			t.Errorf("session returned before abort completed: %v", err)
		default:
		}
		if closeCalls != 0 {
			t.Error("LDAP cleanup raced the pending physical abort")
		}
		close(release)
		err := <-result
		if closeCalls != 1 || !errors.Is(err, cause) || !errors.Is(err, context.Canceled) || !errors.Is(err, closeErr) {
			t.Fatalf("joined abort closes=%d error=%v", closeCalls, err)
		}
	})
}

func TestDiagnosticTicketCancellationWaitsForAcquisition(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		defer cancel(nil)
		cause := &os.PathError{Op: "cancel", Path: "pending-ticket", Err: os.ErrPermission}
		ticketErr := &net.OpError{Op: "read", Net: "tcp", Err: io.ErrUnexpectedEOF}
		entered, release := make(chan struct{}), make(chan struct{})
		result := make(chan error, 1)
		closeCalls, abortCalls, ticketCalls, bindCalls := 0, 0, 0, 0
		go func() {
			result <- runDiagnosticLDAPSession(ctx, diagnosticCloseFunc(func() error {
				closeCalls++
				return nil
			}), diagnosticCloseFunc(func() error {
				abortCalls++
				return nil
			}), func() error {
				_, err := trySPNCandidates(ctx, []string{"ldap/one", "ldap/must-not-attempt"}, "bind phase", func(spn string) error {
					_, _, acquireErr := diagnosticServiceTicket(ctx, spn, func(string) (messages.Ticket, types.EncryptionKey, error) {
						ticketCalls++
						close(entered)
						<-release
						return messages.Ticket{}, types.EncryptionKey{}, ticketErr
					})
					if acquireErr != nil {
						return acquireErr
					}
					bindCalls++
					return nil
				})
				return err
			})
		}()
		<-entered
		cancel(cause)
		synctest.Wait()
		if abortCalls != 1 || closeCalls != 0 {
			t.Errorf("pending ticket aborts=%d LDAP closes=%d", abortCalls, closeCalls)
		}
		select {
		case err := <-result:
			t.Errorf("returned before synchronous ticket acquisition completed: %v", err)
		default:
		}
		close(release)
		err := <-result
		if ticketCalls != 1 || bindCalls != 0 || closeCalls != 1 || abortCalls != 1 ||
			!errors.Is(err, cause) || !errors.Is(err, context.Canceled) || !errors.Is(err, ticketErr) {
			t.Fatalf("ticket calls=%d binds=%d closes=%d aborts=%d error=%v", ticketCalls, bindCalls, closeCalls, abortCalls, err)
		}
	})
}

type diagnosticGSSAPIClient struct {
	initCalls   int
	deleteCalls int
}

func (client *diagnosticGSSAPIClient) InitSecContext(string, []byte) ([]byte, bool, error) {
	client.initCalls++
	return []byte("synthetic-noncredential-token"), true, nil
}

func (client *diagnosticGSSAPIClient) InitSecContextWithOptions(target string, token []byte, _ []int) ([]byte, bool, error) {
	return client.InitSecContext(target, token)
}

func (*diagnosticGSSAPIClient) NegotiateSaslAuth([]byte, string) ([]byte, error) {
	return nil, errors.New("unexpected SASL negotiation in stalled fixture")
}

func (client *diagnosticGSSAPIClient) DeleteSecContext() error {
	client.deleteCalls++
	return nil
}

func TestDiagnosticLDAPBindCancellation(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name     string
		read     bool
		deadline bool
		tls      bool
	}{
		{name: "stalled-read", read: true},
		{name: "stalled-write"},
		{name: "read-deadline", read: true, deadline: true},
		{name: "tls-stalled-read", read: true, tls: true},
		{name: "tls-stalled-write", tls: true},
		{name: "tls-read-deadline", read: true, deadline: true, tls: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				client, peer := net.Pipe()
				defer func() {
					if closeErr := errors.Join(client.Close(), peer.Close()); closeErr != nil {
						t.Errorf("close bind fixture: %v", closeErr)
					}
				}()
				var conn *ldap.Conn
				readPeer := peer
				if test.tls {
					certificate, roots := diagnosticTLSCertificate(t)
					server := tls.Server(peer, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}})
					handshake := make(chan error, 1)
					go func() { handshake <- server.Handshake() }()
					var dialErr error
					conn, _, dialErr = dialDiagnosticLDAP(t.Context(), "ldaps://dc.example.test",
						&tls.Config{ServerName: "dc.example.test", MinVersion: tls.VersionTLS12, RootCAs: roots},
						diagnosticLDAPDialer(func(context.Context, string, string) (net.Conn, error) { return client, nil }))
					serverErr := <-handshake
					if dialErr != nil || serverErr != nil || conn == nil {
						t.Fatalf("bind TLS setup client=%v server=%v", dialErr, serverErr)
					}
					readPeer = server
				} else {
					conn = ldap.NewConn(client, false)
					conn.Start()
					conn.SetTimeout(2 * time.Second)
				}
				ctx, cancel := context.WithCancelCause(t.Context())
				defer cancel(nil)
				cause := &os.PathError{Op: "cancel", Path: test.name, Err: os.ErrPermission}
				if test.deadline {
					var stop context.CancelFunc
					ctx, stop = context.WithDeadlineCause(ctx, time.Now().Add(time.Second), cause)
					defer stop()
				}
				var peerDone chan error
				entered := make(chan struct{})
				if test.read {
					peerDone = make(chan error, 1)
					go func() {
						var first [1]byte
						_, readErr := io.ReadFull(readPeer, first[:])
						close(entered)
						if readErr == nil {
							_, readErr = io.Copy(io.Discard, readPeer)
						}
						peerDone <- readErr
					}()
				}
				gssClient := &diagnosticGSSAPIClient{}
				result := make(chan error, 1)
				attemptCalls := 0
				started := time.Now()
				go func() {
					result <- runDiagnosticLDAPSession(ctx, conn, client, func() error {
						_, err := trySPNCandidates(ctx, []string{"ldap/one", "ldap/must-not-attempt"}, "bind phase", func(spn string) error {
							attemptCalls++
							return bindDiagnosticGSS(ctx, conn, gssClient, spn)
						})
						return err
					})
				}()
				if test.read {
					<-entered
				}
				synctest.Wait()
				if test.deadline {
					time.Sleep(time.Second)
				} else {
					cancel(cause)
				}
				err := <-result
				if peerDone != nil {
					if peerErr := <-peerDone; peerErr != nil && (!test.tls || !errors.Is(peerErr, io.ErrUnexpectedEOF)) {
						t.Errorf("bind peer: %v", peerErr)
					}
				}
				wantElapsed := time.Duration(0)
				sentinel := context.Canceled
				if test.deadline {
					wantElapsed, sentinel = time.Second, context.DeadlineExceeded
				}
				if !errors.Is(err, sentinel) || !errors.Is(err, cause) || attemptCalls != 1 ||
					gssClient.initCalls != 1 || gssClient.deleteCalls != 1 || time.Since(started) != wantElapsed {
					t.Fatalf("bind attempts=%d init=%d delete=%d elapsed=%v error=%v",
						attemptCalls, gssClient.initCalls, gssClient.deleteCalls, time.Since(started), err)
				}
			})
		})
	}
}

func TestFinishLDAPDiagnostic(t *testing.T) {
	t.Parallel()
	bindErr := errors.New("synthetic bind failure")
	closeErr := &net.OpError{
		Op:   "close",
		Net:  "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 636},
		Err:  io.ErrUnexpectedEOF,
	}
	cleanupErr := &os.PathError{Op: "remove", Path: "synthetic-krb5.conf", Err: os.ErrPermission}
	for _, test := range []struct {
		name         string
		operationErr error
		closeErr     error
		cleanupErr   error
	}{
		{name: "success"},
		{name: "operation-failure", operationErr: bindErr},
		{name: "close-failure", closeErr: closeErr},
		{name: "operation-and-close-failures", operationErr: bindErr, closeErr: closeErr},
		{name: "wrapped-close-failure", closeErr: fmt.Errorf("transport: %w", closeErr)},
		{
			name:         "operation-close-and-temporary-cleanup-failures",
			operationErr: bindErr,
			closeErr:     closeErr,
			cleanupErr:   cleanupErr,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var events []string
			closeCalls := 0
			conn := diagnosticCloseFunc(func() error {
				closeCalls++
				events = append(events, "ldap-close")
				return test.closeErr
			})
			result := func() (resultErr error) {
				defer func() {
					events = append(events, "temporary-cleanup")
					resultErr = errors.Join(resultErr, test.cleanupErr)
				}()
				defer func() { resultErr = finishLDAPDiagnostic(conn, resultErr) }()
				events = append(events, "operation")
				return test.operationErr
			}()
			if closeCalls != 1 || !slices.Equal(events, []string{"operation", "ldap-close", "temporary-cleanup"}) {
				t.Fatalf("diagnostic cleanup retried or ran out of order: closes=%d events=%v", closeCalls, events)
			}
			wantFailure := test.operationErr != nil || test.closeErr != nil || test.cleanupErr != nil
			if (result != nil) != wantFailure {
				t.Fatalf("wrong diagnostic outcome: %v", result)
			}
			for _, cause := range []error{test.operationErr, test.closeErr, test.cleanupErr} {
				if cause != nil && !errors.Is(result, cause) {
					t.Fatalf("diagnostic lost cause %v: %v", cause, result)
				}
			}
			if test.closeErr != nil {
				cause, ok := errors.AsType[*net.OpError](result)
				if !ok || cause == nil || cause != closeErr || !errors.Is(result, io.ErrUnexpectedEOF) {
					t.Fatalf("diagnostic lost typed socket-close provenance: %v", result)
				}
				if want := "close protected LDAP diagnostic connection: " + test.closeErr.Error(); !strings.Contains(result.Error(), want) {
					t.Fatalf("diagnostic close failure lacks context: %v", result)
				}
			}
			if test.cleanupErr != nil {
				cause, ok := errors.AsType[*os.PathError](result)
				if !ok || cause == nil || cause != cleanupErr || !errors.Is(result, os.ErrPermission) {
					t.Fatalf("later temporary cleanup lost its typed cause: %v", result)
				}
			}
		})
	}
}

func TestValidateDiagnosticIdentity(t *testing.T) {
	t.Parallel()
	const kerberosError = "kerberos config missing: keytab and principal are required"
	for _, test := range []struct {
		name      string
		kerberos  *appconfig.KerberosConfig
		dnsDomain string
		wantError string
	}{
		{name: "missing-all", wantError: kerberosError},
		{name: "missing-kerberos", dnsDomain: "example.test", wantError: kerberosError},
		{name: "empty-kerberos", kerberos: &appconfig.KerberosConfig{}, dnsDomain: "example.test", wantError: kerberosError},
		{
			name: "missing-keytab", kerberos: &appconfig.KerberosConfig{Principal: "user@EXAMPLE.TEST"},
			dnsDomain: "example.test", wantError: kerberosError,
		},
		{
			name: "missing-principal", kerberos: &appconfig.KerberosConfig{Keytab: "fixture.keytab"},
			dnsDomain: "example.test", wantError: kerberosError,
		},
		{
			name: "kerberos-before-domain", kerberos: &appconfig.KerberosConfig{Keytab: "fixture.keytab"},
			wantError: kerberosError,
		},
		{
			name: "missing-domain", kerberos: &appconfig.KerberosConfig{Keytab: "fixture.keytab", Principal: "user@EXAMPLE.TEST"},
			wantError: "domain dns_domain is required",
		},
		{
			name: "complete", kerberos: &appconfig.KerberosConfig{Keytab: "fixture.keytab", Principal: "user@EXAMPLE.TEST"},
			dnsDomain: "example.test",
		},
		{
			name: "whitespace-unchanged", kerberos: &appconfig.KerberosConfig{Keytab: " ", Principal: "\t"},
			dnsDomain: " ",
		},
		{
			name: "binary-unchanged", kerberos: &appconfig.KerberosConfig{Keytab: "\x00\xff", Principal: "\x00\xfe"},
			dnsDomain: "\x00\xfd",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var original appconfig.KerberosConfig
			if test.kerberos != nil {
				original = *test.kerberos
			}
			err := validateDiagnosticIdentity(test.kerberos, test.dnsDomain)
			if test.kerberos != nil && *test.kerberos != original {
				t.Fatal("validation mutated Kerberos configuration")
			}
			if test.wantError == "" {
				if err != nil {
					t.Fatalf("previously accepted identity rejected: %v", err)
				}
				return
			}
			if err == nil || err.Error() != test.wantError {
				t.Fatalf("validation error=%v, want %q", err, test.wantError)
			}
		})
	}
}

func TestDiagnosticTargetRealm(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name   string
		spn    string
		domain string
		want   string
	}{
		{name: "empty"},
		{name: "empty-spn-fallback", domain: "example.test", want: "EXAMPLE.TEST"},
		{name: "bare-spn", spn: "ldap/dc.example.test", domain: "example.test", want: "EXAMPLE.TEST"},
		{name: "explicit-realm", spn: "ldap/dc@OTHER.TEST", domain: "example.test", want: "OTHER.TEST"},
		{name: "uppercase-realm", spn: "ldap/dc@Other.Test", want: "OTHER.TEST"},
		{name: "last-delimiter", spn: "ldap/dc@INNER@OUTER", want: "OUTER"},
		{name: "empty-realm-fallback", spn: "ldap/dc@INNER@", domain: "example.test", want: "EXAMPLE.TEST"},
		{name: "empty-service", spn: "@OTHER.TEST", want: "OTHER.TEST"},
		{name: "delimiter-only", spn: "@", domain: "example.test", want: "EXAMPLE.TEST"},
		{name: "instance", spn: "ldap/dc/instance@OTHER.TEST", want: "OTHER.TEST"},
		{name: "whitespace-realm", spn: "ldap/dc@ other.test ", want: " OTHER.TEST "},
		{name: "whitespace-fallback", spn: "ldap/dc@", domain: " example.test ", want: " EXAMPLE.TEST "},
		{name: "unicode", spn: "ldap/dc@r\u00e4lm", want: "R\u00c4LM"},
		{name: "invalid-utf8", spn: "ldap/dc@\x00r\xff", want: "\x00R\ufffd"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := diagnosticTargetRealm(test.spn, test.domain); got != test.want {
				t.Fatalf("target realm for (%q, %q)=%q, want %q", test.spn, test.domain, got, test.want)
			}
		})
	}
}

func TestSplitPrincipal(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name          string
		principal     string
		fallbackRealm string
		wantUsername  string
		wantRealm     string
	}{
		{name: "empty"},
		{name: "empty-with-fallback", fallbackRealm: "FALLBACK", wantRealm: "FALLBACK"},
		{name: "bare", principal: "machine$", fallbackRealm: "FALLBACK", wantUsername: "machine$", wantRealm: "FALLBACK"},
		{name: "explicit", principal: "machine$@EXAMPLE.TEST", wantUsername: "machine$", wantRealm: "EXAMPLE.TEST"},
		{
			name: "explicit-overrides-fallback", principal: "machine$@EXPLICIT", fallbackRealm: "FALLBACK",
			wantUsername: "machine$", wantRealm: "EXPLICIT",
		},
		{name: "empty-realm", principal: "machine$@", fallbackRealm: "FALLBACK", wantUsername: "machine$", wantRealm: "FALLBACK"},
		{name: "empty-name", principal: "@REALM", fallbackRealm: "FALLBACK", wantRealm: "REALM"},
		{name: "delimiter-only", principal: "@", fallbackRealm: "FALLBACK", wantRealm: "FALLBACK"},
		{name: "first-delimiter", principal: "user@REALM@TAIL", wantUsername: "user", wantRealm: "REALM@TAIL"},
		{name: "instance", principal: "host/server@REALM", wantUsername: "host/server", wantRealm: "REALM"},
		{name: "case-and-space", principal: " User @Realm ", wantUsername: " User ", wantRealm: "Realm "},
		{name: "exact-bytes", principal: "u\x00\xff@r\x00\xfe", wantUsername: "u\x00\xff", wantRealm: "r\x00\xfe"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			username, realm := splitPrincipal(test.principal, test.fallbackRealm)
			if username != test.wantUsername || realm != test.wantRealm {
				t.Fatalf(
					"splitPrincipal(%q, %q) = (%q, %q), want (%q, %q)",
					test.principal,
					test.fallbackRealm,
					username,
					realm,
					test.wantUsername,
					test.wantRealm,
				)
			}
		})
	}
}

func TestStripSPNRealm(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		spn  string
		want string
	}{
		{name: "empty"},
		{name: "bare", spn: "ldap/dc.example.test", want: "ldap/dc.example.test"},
		{name: "explicit", spn: "ldap/dc@REALM", want: "ldap/dc"},
		{name: "instance", spn: "ldap/dc/instance@REALM", want: "ldap/dc/instance"},
		{name: "last-delimiter", spn: "ldap/dc@INNER@OUTER", want: "ldap/dc@INNER"},
		{name: "empty-realm", spn: "ldap/dc@", want: "ldap/dc"},
		{name: "empty-service", spn: "@REALM"},
		{name: "exact-bytes", spn: "ldap/\x00\xff@r\xfe", want: "ldap/\x00\xff"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			if got := stripSPNRealm(test.spn); got != test.want {
				t.Fatalf("stripSPNRealm(%q) = %q, want %q", test.spn, got, test.want)
			}
		})
	}
}

func TestDiscoverKDC(t *testing.T) {
	t.Parallel()
	const domain = "example.test"
	const query = "_kerberos._tcp.dc._msdcs." + domain
	const server = "192.0.2.53:53"
	dnsError := &net.DNSError{
		UnwrapErr: context.DeadlineExceeded,
		Err:       "synthetic resolver timeout",
		Name:      query,
		Server:    server,
		IsTimeout: true,
	}
	wrappedError := fmt.Errorf("resolver: %w", dnsError)
	for _, test := range []struct {
		name    string
		records []*net.SRV
		cause   error
		want    string
	}{
		{name: "timeout", cause: dnsError},
		{name: "wrapped-timeout", cause: wrappedError},
		{
			name:    "error-with-records",
			records: []*net.SRV{{Target: "must-not-use.example.test.", Port: 88}},
			cause:   dnsError,
		},
		{name: "no-records"},
		{name: "empty-records", records: []*net.SRV{}},
		{
			name:    "default-port",
			records: []*net.SRV{{Target: "kdc.example.test."}},
			want:    "kdc.example.test:88",
		},
		{
			name:    "explicit-port",
			records: []*net.SRV{{Target: "kdc.example.test", Port: 750}},
			want:    "kdc.example.test:750",
		},
		{
			name: "first-record",
			records: []*net.SRV{
				{Target: "first.example.test.", Port: 88},
				{Target: "second.example.test.", Port: 750},
			},
			want: "first.example.test:88",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			got, err := discoverKDCWithLookup(t.Context(), domain, func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
				calls++
				if ctx != t.Context() {
					t.Fatal("lookup did not receive the caller's context")
				}
				queryMatches := service == "" && proto == "" && name == query
				if !queryMatches {
					t.Fatalf(
						"unexpected SRV query: %q %q %q",
						service,
						proto,
						name,
					)
				}
				return query, test.records, test.cause
			})
			if calls != 1 || got != test.want {
				t.Fatalf(
					"discovery: calls=%d endpoint=%q, want one query and %q",
					calls,
					got,
					test.want,
				)
			}
			if test.want != "" {
				if err != nil {
					t.Fatalf("valid SRV response rejected: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("failed or empty lookup reported success")
			}
			if test.cause == nil {
				if want := "no KDC SRV records for " + query; err.Error() != want {
					t.Fatalf("empty response: got %q, want %q", err, want)
				}
				return
			}
			if !errors.Is(err, test.cause) || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("discovery lost its resolver cause: %v", err)
			}
			cause, ok := errors.AsType[*net.DNSError](err)
			if !ok || cause == nil {
				t.Fatalf("discovery lost its typed resolver provenance: %v", err)
			}
			matchesProvenance := cause == dnsError && cause.Name == query && cause.Server == server
			if !matchesProvenance || !cause.Timeout() {
				t.Fatalf("discovery changed its resolver provenance: %+v", cause)
			}
			if want := "DNS SRV lookup failed for " + query + ": " + test.cause.Error(); err.Error() != want {
				t.Fatalf("resolver error text changed: got %q, want %q", err, want)
			}
		})
	}
}

func TestDiscoverKDCCancellation(t *testing.T) {
	t.Parallel()
	testDiagnosticSRVCancellation(t, "_kerberos._tcp.dc._msdcs.example.test", discoverKDCWithLookup)
}

func TestDiscoverDCCancellation(t *testing.T) {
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
			testDiagnosticSRVCancellation(t, "_ldap._tcp.dc._msdcs.example.test", func(ctx context.Context, domain string, lookup diagnosticSRVLookup) (string, error) {
				return discoverDCWithLookup(ctx, domain, transport.useTLS, lookup)
			})
		})
	}
}

func testDiagnosticSRVCancellation(
	t *testing.T,
	query string,
	discover func(context.Context, string, diagnosticSRVLookup) (string, error),
) {
	t.Helper()
	for _, test := range []struct {
		name        string
		before      bool
		deadline    bool
		records     bool
		resolverErr bool
		closeError  bool
	}{
		{name: "pre-canceled", before: true},
		{name: "pre-expired", before: true, deadline: true},
		{name: "canceled-empty"},
		{name: "canceled-reply", records: true},
		{name: "canceled-error", resolverErr: true},
		{name: "canceled-error-and-reply", resolverErr: true, records: true},
		{name: "canceled-close-error-and-reply", resolverErr: true, records: true, closeError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			cause := &os.PathError{Op: "cancel", Path: "synthetic-KDC-owner", Err: os.ErrPermission}
			ctx, cancel := context.WithCancelCause(t.Context())
			t.Cleanup(func() { cancel(nil) })
			sentinel := context.Canceled
			if test.before {
				cancel(cause)
			}
			if test.deadline {
				var release context.CancelFunc
				ctx, release = context.WithDeadlineCause(t.Context(), time.Unix(1, 0), cause)
				t.Cleanup(release)
				sentinel = context.DeadlineExceeded
			}
			resolverErr := &net.DNSError{Err: "synthetic lookup failure", Name: query}
			calls := 0
			returned := false
			got, err := discover(ctx, "example.test", func(lookupCtx context.Context, service, proto, name string) (string, []*net.SRV, error) {
				calls++
				defer func() { returned = true }()
				if lookupCtx != ctx || service != "" || proto != "" || name != resolverErr.Name {
					t.Fatal("lookup context or SRV query changed")
				}
				cancel(cause)
				var records []*net.SRV
				if test.records {
					records = []*net.SRV{{Target: "must-not-use.example.test.", Port: 88}}
				}
				if test.resolverErr {
					if test.closeError {
						return "", records, fmt.Errorf("%w: %w", errDiagnosticDNSSocketClose, resolverErr)
					}
					return "", records, resolverErr
				}
				return "", records, nil
			})
			wantCalls := 1
			if test.before {
				wantCalls = 0
			}
			if calls != wantCalls || returned != (wantCalls == 1) || got != "" {
				t.Fatalf("discovery: calls=%d callback-returned=%v endpoint=%q, want %d completed calls and no endpoint", calls, returned, got, wantCalls)
			}
			if !errors.Is(err, sentinel) || !errors.Is(err, cause) || !errors.Is(err, os.ErrPermission) {
				t.Fatalf("lookup lost its cancellation causes: %v", err)
			}
			actual, ok := errors.AsType[*os.PathError](err)
			if !ok || actual != cause {
				t.Fatalf("lookup changed its cancellation provenance: %v", err)
			}
			if test.resolverErr && !errors.Is(err, resolverErr) {
				t.Fatalf("cancellation lost the known resolver failure: %v", err)
			}
			if test.closeError && !errors.Is(err, errDiagnosticDNSSocketClose) {
				t.Fatalf("cancellation lost its socket-close classification: %v", err)
			}
			if !strings.HasPrefix(err.Error(), "DNS SRV lookup failed for "+resolverErr.Name+": ") {
				t.Fatalf("lookup lost its query context: %v", err)
			}
		})
	}
}

func TestDiscoverDCFailureClassification(t *testing.T) {
	t.Parallel()
	cause := &net.OpError{Op: "close", Net: "udp", Err: os.ErrPermission}
	for _, transport := range []struct {
		name     string
		useTLS   bool
		fallback string
	}{
		{name: "plain-port-default", fallback: "ldap://example.test:389"},
		{name: "legacy-tls-port-default", useTLS: true, fallback: "ldap://example.test:636"},
	} {
		t.Run(transport.name, func(t *testing.T) {
			t.Parallel()
			for _, test := range []struct {
				name     string
				failure  error
				fallback bool
			}{
				{name: "socket-failure", failure: fmt.Errorf("%w: %w", errDiagnosticDNSSocketClose, cause)},
				{name: "independent-resolver-cancellation", failure: fmt.Errorf("private resolver: %w", context.Canceled), fallback: true},
			} {
				t.Run(test.name, func(t *testing.T) {
					t.Parallel()
					calls := 0
					got, err := discoverDCWithLookup(t.Context(), "example.test", transport.useTLS, func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
						calls++
						if ctx != t.Context() || service != "" || proto != "" || name != "_ldap._tcp.dc._msdcs.example.test" {
							t.Fatal("LDAP discovery lookup lost its context or query")
						}
						return "", []*net.SRV{{Target: "must-not-use.example.test.", Port: 1389}}, test.failure
					})
					if calls != 1 {
						t.Fatalf("LDAP discovery made %d calls, want one", calls)
					}
					if test.fallback {
						if err != nil || got != transport.fallback {
							t.Fatalf("ordinary DNS failure: endpoint=%q error=%v, want %q without error", got, err, transport.fallback)
						}
						return
					}
					if got != "" || !errors.Is(err, errDiagnosticDNSSocketClose) || !errors.Is(err, cause) {
						t.Fatalf("socket failure became fallback: endpoint=%q error=%v", got, err)
					}
					actual, ok := errors.AsType[*net.OpError](err)
					if !ok || actual != cause {
						t.Fatalf("LDAP discovery lost its socket-close provenance: %v", err)
					}
				})
			}
		})
	}
}

func TestDiscoverKDCStalledResolver(t *testing.T) {
	t.Parallel()
	address, received := newDiagnosticDNSPeer(t, false)
	type contextKey struct{}
	cause := &os.PathError{Op: "cancel", Path: "private-DNS-owner", Err: os.ErrPermission}
	ctx, cancel := context.WithCancelCause(context.WithValue(t.Context(), contextKey{}, true))
	defer cancel(nil)
	dial := func(lookupCtx context.Context, _, _ string) (net.Conn, error) {
		if lookupCtx.Value(contextKey{}) != true {
			return nil, errors.New("private DNS resolver lost the caller context")
		}
		var dialer net.Dialer
		conn, err := dialer.DialContext(lookupCtx, "udp", address)
		if err != nil {
			return nil, fmt.Errorf("dial private DNS peer: %w", err)
		}
		return conn, nil
	}
	type result struct {
		endpoint string
		err      error
		finished time.Time
	}
	results := make(chan result, 1)
	exited := make(chan struct{})
	calls := 0
	go func() {
		defer close(exited)
		endpoint, err := discoverKDCWithLookup(ctx, "example.test.", func(lookupCtx context.Context, service, proto, name string) (string, []*net.SRV, error) {
			calls++
			canonical, records, lookupErr := lookupDiagnosticSRVWithDial(lookupCtx, service, proto, name, dial)
			if lookupErr != nil {
				return canonical, records, fmt.Errorf("private DNS SRV lookup: %w", lookupErr)
			}
			return canonical, records, nil
		})
		results <- result{endpoint: endpoint, err: err, finished: time.Now()}
	}()
	t.Cleanup(func() {
		cancel(cause)
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			t.Error("private DNS lookup worker did not join")
		}
	})
	select {
	case <-received:
	case <-time.After(5 * time.Second):
		t.Fatal("private DNS peer did not receive a query")
	}
	select {
	case early := <-results:
		t.Fatalf("stalled DNS lookup returned before cancellation: %+v", early)
	default:
	}
	canceledAt := time.Now()
	cancel(cause)
	select {
	case actual := <-results:
		if elapsed := actual.finished.Sub(canceledAt); elapsed > 5*time.Second {
			t.Fatalf("DNS cancellation took %s, maximum five seconds", elapsed)
		}
		if actual.endpoint != "" || calls != 1 || !errors.Is(actual.err, context.Canceled) || !errors.Is(actual.err, cause) {
			t.Fatalf("canceled DNS lookup: endpoint=%q calls=%d error=%v", actual.endpoint, calls, actual.err)
		}
		resolverErr, ok := errors.AsType[*net.DNSError](actual.err)
		if !ok || resolverErr == nil {
			t.Fatalf("cancellation lost the real DNS resolver error: %v", actual.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stalled DNS lookup did not return within five seconds of cancellation")
	}
}

func TestLookupDiagnosticSRVReply(t *testing.T) {
	t.Parallel()
	address, _ := newDiagnosticDNSPeer(t, true)
	const query = "_kerberos._tcp.dc._msdcs.example.test."
	var dialer net.Dialer
	canonical, records, err := lookupDiagnosticSRVWithDial(t.Context(), "", "", query, func(ctx context.Context, network, _ string) (net.Conn, error) {
		socket, dialErr := dialer.DialContext(ctx, network, address)
		if dialErr != nil {
			return nil, fmt.Errorf("dial private DNS reply peer: %w", dialErr)
		}
		return socket, nil
	})
	if err != nil || len(records) != 1 {
		t.Fatalf("private DNS reply: records=%v error=%v", records, err)
	}
	want := net.SRV{Target: "dc.example.test.", Port: 88, Priority: 7, Weight: 9}
	if canonical != query || records[0] == nil || *records[0] != want {
		t.Fatalf("private DNS reply changed: canonical=%q records=%v", canonical, records)
	}
}

func TestCloseDiagnosticDNSSockets(t *testing.T) {
	t.Parallel()
	cause := &net.OpError{Op: "close", Net: "udp", Err: os.ErrPermission}
	for _, test := range []struct {
		name     string
		failures []error
		wantErr  bool
	}{
		{name: "empty"},
		{name: "success", failures: []error{nil}},
		{name: "already-closed", failures: []error{net.ErrClosed}},
		{name: "wrapped-closed", failures: []error{fmt.Errorf("socket: %w", net.ErrClosed)}},
		{name: "typed-failure", failures: []error{cause}, wantErr: true},
		{name: "mixed-failures", failures: []error{nil, cause, net.ErrClosed, cause}, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var sockets []net.Conn
			var fixtures []*diagnosticDNSSocketFixture
			for _, failure := range test.failures {
				fixture := &diagnosticDNSSocketFixture{failure: failure}
				fixtures = append(fixtures, fixture)
				sockets = append(sockets, fixture)
			}
			err := closeDiagnosticDNSSockets(sockets)
			for _, fixture := range fixtures {
				if fixture.calls != 1 {
					t.Fatalf("socket closed %d times, want one owner close", fixture.calls)
				}
			}
			if !test.wantErr {
				if err != nil {
					t.Fatalf("expected shutdown reported failure: %v", err)
				}
				return
			}
			actual, ok := errors.AsType[*net.OpError](err)
			if !ok || actual != cause || !errors.Is(err, os.ErrPermission) || !errors.Is(err, errDiagnosticDNSSocketClose) {
				t.Fatalf("socket shutdown lost its typed failure: %v", err)
			}
		})
	}
}

type diagnosticDNSSocketFixture struct {
	net.Conn
	failure error
	calls   int
}

func (socket *diagnosticDNSSocketFixture) Close() error {
	socket.calls++
	return socket.failure
}

func newDiagnosticDNSPeer(t *testing.T, respond bool) (string, <-chan struct{}) {
	t.Helper()
	peer, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	received := make(chan struct{})
	exited := make(chan struct{})
	var readErr error
	go func() {
		defer close(exited)
		request := make([]byte, 4096)
		var count int
		var remote net.Addr
		count, remote, readErr = peer.ReadFrom(request)
		if readErr == nil {
			close(received)
			if respond {
				readErr = replyDiagnosticDNSQuery(peer, request[:count], remote)
			}
		}
	}()
	t.Cleanup(func() {
		if closeErr := peer.Close(); closeErr != nil {
			t.Errorf("close private DNS peer: %v", closeErr)
		}
		select {
		case <-exited:
			if readErr != nil && !errors.Is(readErr, net.ErrClosed) {
				t.Errorf("read private DNS request: %v", readErr)
			}
		case <-time.After(5 * time.Second):
			t.Error("private DNS peer worker did not join")
		}
	})
	if deadlineErr := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	return peer.LocalAddr().String(), received
}

func replyDiagnosticDNSQuery(peer net.PacketConn, payload []byte, remote net.Addr) error {
	var request dnsmessage.Message
	if err := request.Unpack(payload); err != nil {
		return fmt.Errorf("parse private DNS query: %w", err)
	}
	if len(request.Questions) != 1 || request.Questions[0].Type != dnsmessage.TypeSRV {
		return errors.New("private DNS peer expected one SRV question")
	}
	target, err := dnsmessage.NewName("dc.example.test.")
	if err != nil {
		return fmt.Errorf("build private DNS target: %w", err)
	}
	response := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: request.ID, Response: true},
		Questions: request.Questions,
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{
				Name: request.Questions[0].Name, Type: dnsmessage.TypeSRV,
				Class: dnsmessage.ClassINET, TTL: 60,
			},
			Body: &dnsmessage.SRVResource{Target: target, Port: 88, Priority: 7, Weight: 9},
		}},
	}
	reply, err := response.Pack()
	if err != nil {
		return fmt.Errorf("encode private DNS reply: %w", err)
	}
	written, err := peer.WriteTo(reply, remote)
	if err != nil {
		return fmt.Errorf("write private DNS reply: %w", err)
	}
	if written != len(reply) {
		return fmt.Errorf("write private DNS reply: %w", io.ErrShortWrite)
	}
	return nil
}

func TestDiscoverDC(t *testing.T) {
	t.Parallel()
	const domain = "example.test"
	const query = "_ldap._tcp.dc._msdcs." + domain
	dnsError := &net.DNSError{
		UnwrapErr: context.DeadlineExceeded,
		Err:       "synthetic resolver timeout",
		Name:      query,
		Server:    "192.0.2.53:53",
		IsTimeout: true,
	}
	for _, test := range []struct {
		name    string
		records []*net.SRV
		cause   error
		plain   string
		tls     string
	}{
		{
			name: "timeout", cause: dnsError,
			plain: "ldap://example.test:389", tls: "ldap://example.test:636",
		},
		{
			name: "wrapped-timeout", cause: fmt.Errorf("resolver: %w", dnsError),
			plain: "ldap://example.test:389", tls: "ldap://example.test:636",
		},
		{
			name:    "error-with-records",
			records: []*net.SRV{{Target: "must-not-use.example.test.", Port: 1389}},
			cause:   dnsError,
			plain:   "ldap://example.test:389", tls: "ldap://example.test:636",
		},
		{
			name:  "no-records",
			plain: "ldap://example.test:389", tls: "ldap://example.test:636",
		},
		{
			name: "empty-records", records: []*net.SRV{},
			plain: "ldap://example.test:389", tls: "ldap://example.test:636",
		},
		{
			name: "default-port", records: []*net.SRV{{Target: "dc.example.test."}},
			plain: "ldap://dc.example.test:389", tls: "ldap://dc.example.test:636",
		},
		{
			name: "no-trailing-dot", records: []*net.SRV{{Target: "dc.example.test"}},
			plain: "ldap://dc.example.test:389", tls: "ldap://dc.example.test:636",
		},
		{
			name: "explicit-port", records: []*net.SRV{{Target: "dc.example.test.", Port: 1389}},
			plain: "ldap://dc.example.test:1389", tls: "ldap://dc.example.test:1389",
		},
		{
			name: "minimum-port", records: []*net.SRV{{Target: "dc.example.test.", Port: 1}},
			plain: "ldap://dc.example.test:1", tls: "ldap://dc.example.test:1",
		},
		{
			name: "maximum-port", records: []*net.SRV{{Target: "dc.example.test.", Port: 65535}},
			plain: "ldap://dc.example.test:65535", tls: "ldap://dc.example.test:65535",
		},
		{
			name: "first-record",
			records: []*net.SRV{
				{Target: "first.example.test.", Port: 1389, Priority: 100, Weight: 1},
				{Target: "second.example.test.", Port: 2389, Priority: 0, Weight: 100},
			},
			plain: "ldap://first.example.test:1389", tls: "ldap://first.example.test:1389",
		},
		{
			name: "trim-one-dot", records: []*net.SRV{{Target: "dc.example.test.."}},
			plain: "ldap://dc.example.test.:389", tls: "ldap://dc.example.test.:636",
		},
		{
			name: "empty-target", records: []*net.SRV{{}},
			plain: "ldap://:389", tls: "ldap://:636",
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			for _, transport := range []struct {
				name   string
				useTLS bool
				want   string
			}{
				{name: "plain-port-default", want: test.plain},
				{name: "legacy-tls-port-default", useTLS: true, want: test.tls},
			} {
				t.Run(transport.name, func(t *testing.T) {
					t.Parallel()
					records := make([]*net.SRV, len(test.records))
					values := make([]net.SRV, len(test.records))
					for i, record := range test.records {
						values[i] = *record
						copyOfRecord := *record
						records[i] = &copyOfRecord
					}
					if test.records == nil {
						records = nil
					}
					pointers := slices.Clone(records)
					calls := 0
					got, err := discoverDCWithLookup(t.Context(), domain, transport.useTLS, func(ctx context.Context, service, proto, name string) (string, []*net.SRV, error) {
						calls++
						if ctx != t.Context() || service != "" || proto != "" || name != query {
							t.Fatalf("unexpected SRV query: %q %q %q", service, proto, name)
						}
						return "ignored-canonical.example.test.", records, test.cause
					})
					if err != nil || calls != 1 || got != transport.want {
						t.Fatalf("discovery: endpoint=%q error=%v calls=%d, want %q, nil and one query", got, err, calls, transport.want)
					}
					if !slices.Equal(records, pointers) {
						t.Fatal("discovery changed SRV record pointer order")
					}
					for i, record := range records {
						if *record != values[i] {
							t.Fatalf("discovery changed SRV record %d: %+v, want %+v", i, record, values[i])
						}
					}
				})
			}
		})
	}
}

func TestWriteTempKrb5Conf(t *testing.T) {
	for _, test := range []struct {
		name    string
		missing bool
	}{
		{name: "private-file"},
		{name: "missing-directory", missing: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if test.missing {
				dir = filepath.Join(dir, "missing")
			}
			for _, name := range []string{"TMPDIR", "TMP", "TEMP"} {
				t.Setenv(name, dir)
			}
			path, cleanup, err := writeTempKrb5Conf("EXAMPLE.TEST", "kdc.example.test:88")
			if cleanup != nil {
				t.Cleanup(func() {
					if cleanupErr := cleanup(); cleanupErr != nil {
						t.Error(cleanupErr)
					}
				})
			}
			if test.missing {
				retainedOwnership := path != "" || cleanup != nil
				if retainedOwnership || !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("failed creation lost its cause or retained ownership: path=%q error=%v", path, err)
				}
				cause, ok := errors.AsType[*os.PathError](err)
				if !ok || cause == nil {
					t.Fatalf("creation lost its filesystem provenance: %v", err)
				}
				if cause.Op != "open" || filepath.Dir(cause.Path) != dir {
					t.Fatalf("wrong creation provenance: %+v", cause)
				}
				return
			}
			if err != nil || cleanup == nil {
				t.Fatalf("temporary configuration failed: %v", err)
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := root.Close(); closeErr != nil {
					t.Error(closeErr)
				}
			})
			body, err := root.ReadFile(filepath.Base(path))
			if err != nil {
				t.Fatal(err)
			}
			const want = `[libdefaults]
    dns_lookup_kdc = false
    default_realm = EXAMPLE.TEST

[realms]
    EXAMPLE.TEST = {
        kdc = kdc.example.test:88
    }
`
			if string(body) != want || filepath.Dir(path) != dir {
				t.Fatalf("unexpected temporary configuration: path=%q body=%q", path, body)
			}
			if cleanupErr := cleanup(); cleanupErr != nil {
				t.Fatal(cleanupErr)
			}
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary configuration retained after cleanup: %v", err)
			}
		})
	}
}

type fakeKrb5ConfigFile struct {
	events   []string
	content  string
	written  int
	writeErr error
	closeErr error
}

func (file *fakeKrb5ConfigFile) Write(body []byte) (int, error) {
	file.events = append(file.events, "write")
	file.content = string(body)
	return file.written, file.writeErr
}

func (file *fakeKrb5ConfigFile) Close() error {
	file.events = append(file.events, "close")
	return file.closeErr
}

func (file *fakeKrb5ConfigFile) Name() string {
	return "synthetic.krb5.conf"
}

func TestFinishKrb5Conf(t *testing.T) {
	t.Parallel()
	const content = "synthetic configuration\n"
	writeFailure := errors.New("synthetic write failure")
	closeFailure := errors.New("synthetic close failure")
	removeFailure := &os.PathError{Op: "remove", Path: "synthetic.krb5.conf", Err: os.ErrPermission}
	for _, test := range []struct {
		name        string
		written     int
		writeErr    error
		closeErr    error
		removeErr   error
		wantWrite   error
		wantCleanup error
	}{
		{name: "complete", written: len(content)},
		{name: "short", written: len(content) - 1, wantWrite: io.ErrShortWrite},
		{name: "zero", wantWrite: io.ErrShortWrite},
		{name: "write-failure", writeErr: writeFailure, wantWrite: writeFailure},
		{name: "full-write-with-error", written: len(content), writeErr: writeFailure, wantWrite: writeFailure},
		{name: "close-failure", written: len(content), closeErr: closeFailure},
		{
			name:        "joined-failures",
			written:     len(content) - 1,
			writeErr:    writeFailure,
			closeErr:    closeFailure,
			removeErr:   removeFailure,
			wantWrite:   writeFailure,
			wantCleanup: removeFailure,
		},
		{
			name:        "joined-short-write-failures",
			written:     len(content) - 1,
			closeErr:    closeFailure,
			removeErr:   removeFailure,
			wantWrite:   io.ErrShortWrite,
			wantCleanup: removeFailure,
		},
		{
			name:        "cleanup-failure",
			written:     len(content),
			removeErr:   removeFailure,
			wantCleanup: removeFailure,
		},
		{name: "already-removed", written: len(content), removeErr: os.ErrNotExist},
		{
			name:      "wrapped-already-removed",
			written:   len(content),
			removeErr: fmt.Errorf("remove: %w", os.ErrNotExist),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			file := &fakeKrb5ConfigFile{
				events:   []string{},
				written:  test.written,
				writeErr: test.writeErr,
				closeErr: test.closeErr,
			}
			path, cleanup, err := finishKrb5Conf(file, content, func(path string) error {
				if path != file.Name() {
					t.Fatalf("removing an unowned path: %q", path)
				}
				file.events = append(file.events, "remove")
				return test.removeErr
			})
			if file.content != content {
				t.Fatalf("configuration bytes changed: %q", file.content)
			}
			preparationFailed := test.wantWrite != nil || test.closeErr != nil
			outcome := err
			if preparationFailed && (err == nil || path != "" || cleanup != nil) {
				t.Fatalf("failed preparation retained ownership: path=%q error=%v", path, err)
			}
			if !preparationFailed {
				if err != nil || cleanup == nil {
					t.Fatalf("complete preparation failed: %v", err)
				}
				if path != file.Name() || !slices.Equal(file.events, []string{"write", "close"}) {
					t.Fatalf("configuration was not closed before handoff: path=%q events=%v", path, file.events)
				}
				outcome = cleanup()
			}
			wantFailure := preparationFailed || test.wantCleanup != nil
			if (outcome != nil) != wantFailure {
				t.Fatalf("unexpected preparation/cleanup outcome: %v", outcome)
			}
			wantCauses := []error{test.wantWrite, test.closeErr, test.wantCleanup}
			for _, cause := range []error{writeFailure, closeFailure, removeFailure, io.ErrShortWrite} {
				if errors.Is(outcome, cause) != slices.Contains(wantCauses, cause) {
					t.Fatalf("wrong joined causes: got %v, checking %v", outcome, cause)
				}
			}
			if test.wantCleanup != nil {
				pathError, ok := errors.AsType[*os.PathError](outcome)
				if !ok || pathError != removeFailure {
					t.Fatalf("cleanup lost filesystem provenance: %v", outcome)
				}
			}
			if !slices.Equal(file.events, []string{"write", "close", "remove"}) {
				t.Fatalf("unexpected I/O counts or order: %v", file.events)
			}
		})
	}
}

func TestFinishKrb5ConfCleanupRetry(t *testing.T) {
	t.Parallel()
	const content = "synthetic configuration\n"
	file := &fakeKrb5ConfigFile{events: []string{}, written: len(content)}
	removeCalls := 0
	path, cleanup, err := finishKrb5Conf(file, content, func(path string) error {
		if path != file.Name() {
			t.Fatalf("removing an unowned path: %q", path)
		}
		removeCalls++
		file.events = append(file.events, "remove")
		if removeCalls == 1 {
			return os.ErrPermission
		}
		return nil
	})
	if err != nil || cleanup == nil {
		t.Fatalf("complete preparation failed: %v", err)
	}
	if path != file.Name() || removeCalls != 0 {
		t.Fatalf("premature removal: path=%q calls=%d", path, removeCalls)
	}
	if err := cleanup(); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("removal failure lost its cause: %v", err)
	}
	if removeCalls != 1 {
		t.Fatalf("cleanup retried without permission: %d calls", removeCalls)
	}
	if err := cleanup(); err != nil {
		t.Fatalf("explicit cleanup retry failed: %v", err)
	}
	if !slices.Equal(file.events, []string{"write", "close", "remove", "remove"}) {
		t.Fatalf("cleanup replayed preparation or failed to retry: %v", file.events)
	}
}
