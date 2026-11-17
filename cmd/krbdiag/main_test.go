package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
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

type diagnosticCloseFunc func() error

func (closeConnection diagnosticCloseFunc) Close() error { return closeConnection() }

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
