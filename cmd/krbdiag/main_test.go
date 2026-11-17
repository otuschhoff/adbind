package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDiagnosticConfigurationFailures(t *testing.T) {
	t.Parallel()
	for _, command := range []struct {
		name string
		run  func(string) error
	}{
		{
			name: "legacy-discovery",
			run:  func(path string) error { return runLegacyDiscovery(path, false) },
		},
		{
			name: "tgs",
			run:  func(path string) error { return runTGS(path, "ldap/dc.example.test") },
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
					err := command.run(path)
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
					if want := "failed to load configuration: failed to read config file: " + pathError.Error(); err.Error() != want {
						t.Fatalf("diagnostic error text changed: got %q, want %q", err, want)
					}
				})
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
			got, err := discoverKDCWithLookup(domain, func(service, proto, name string) (string, []*net.SRV, error) {
				calls++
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
				defer cleanup()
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
			cleanup()
			if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary configuration retained after cleanup: %v", err)
			}
		})
	}
}
