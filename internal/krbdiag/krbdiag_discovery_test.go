package krbdiag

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
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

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
