package ldapclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

const (
	boundedReadDN      = "CN=fixture,DC=example,DC=test"
	boundedReadPayload = "\x00\xff"
	boundedReadBytes   = len(boundedReadDN) + 32 + len("payload") + 16 + len(boundedReadPayload) + 8
)

func TestProtectedBoundedReadLifecycle(t *testing.T) {
	for _, mode := range []string{"tls", "gss_seal"} {
		t.Run(mode, func(t *testing.T) {
			kt := keytab.New()
			if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("bounded-read-fixture"), time.Unix(1, 0), 1, 18); err != nil {
				t.Fatal(err)
			}
			body, err := kt.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			defer clear(body)
			path := filepath.Join(t.TempDir(), "machine.keytab")
			if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
				t.Fatal(writeErr)
			}

			var searches atomic.Int32
			seen := make(chan string, 2)
			peer := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
				return boundedReadReply(t, packet, identity, &searches, seen)
			})
			trust, err := peer.Trust.WithProtection(mode)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			client, err := NewADClientContext(ctx, nil, Config{
				Server: peer.URL, DNSDomain: "example.test", Trust: trust, Protection: mode, Dialer: peer,
				KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST",
				KerberosKDCOverride: peer.KDC, ProxySearch: true, Isolated: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if !client.ProxyReadReady() || client.ProxyCredentialTrustGeneration() == "" {
				t.Fatal("protected authenticated client is not ready")
			}
			before := searches.Load()
			checkBoundedReadAdmission(ctx, t, client)
			wireSearches := exerciseBoundedReadMatrix(ctx, t, client)
			checkInterruptedRead(ctx, t, client, seen, false)
			// A canceled request must not close or rebind the shared session.
			checkBoundedReadSuccess(ctx, t, client)
			checkInterruptedRead(ctx, t, client, seen, true)
			if client.ProxyReadReady() {
				t.Fatal("closed connection still admits reads")
			}
			result, err := client.ProxyReadContext(ctx, boundedReadRequest("success"))
			requireBoundedReadStatus(t, result, err, ldap.LDAPResultUnavailable)
			if got, want := int(searches.Load()-before), wireSearches+3; got != want {
				t.Errorf("wire searches = %d, want %d", got, want)
			}
			tls, sealed := peer.TLSMachines.Load(), peer.SealMachines.Load()
			if wantTLS := mode == "tls"; (wantTLS && (tls != 1 || sealed != 0)) ||
				(!wantTLS && (tls != 0 || sealed != 1)) || peer.PlainOperations.Load() != 0 ||
				peer.UserBinds.Load() != 0 || peer.ASRequests.Load() != 1 || peer.TGSRequests.Load() != 1 {
				t.Errorf("unexpected protection or rebind: TLS=%d sealed=%d plain=%d user=%d AS=%d TGS=%d",
					tls, sealed, peer.PlainOperations.Load(), peer.UserBinds.Load(), peer.ASRequests.Load(), peer.TGSRequests.Load())
			}
		})
	}
}

func boundedReadRequest(scenario string) *ldap.SearchRequest {
	return &ldap.SearchRequest{
		BaseDN: boundedReadDN, Scope: ldap.ScopeBaseObject, DerefAliases: ldap.NeverDerefAliases,
		SizeLimit: 1, Filter: "(cn=" + scenario + ")", Attributes: []string{"payload"},
	}
}

func boundedReadReply(t *testing.T, packet *ber.Packet, identity string, searches *atomic.Int32, seen chan<- string) []byte {
	t.Helper()
	op := packet.Children[1]
	if op.Tag != ldap.ApplicationSearchRequest || identity != "machine" {
		t.Errorf("unexpected operation %d with identity %q", op.Tag, identity)
		return nil
	}
	searches.Add(1)
	if op.Children[0].Value == "" {
		return ldaptest.Search(packet, ldap.NewEntry("", map[string][]string{"defaultNamingContext": {"DC=example,DC=test"}}))
	}
	filter, err := ldap.DecompileFilter(op.Children[6])
	attrs := op.Children[7].Children
	if err != nil || op.Children[0].Value != boundedReadDN || op.Children[1].Value != int64(ldap.ScopeBaseObject) ||
		op.Children[3].Value != int64(1) || len(attrs) != 1 || attrs[0].Value != "payload" || len(packet.Children) != 2 {
		t.Errorf("unexpected bounded search shape: filter=%q err=%v attrs=%v", filter, err, attrs)
	}
	row := ldap.NewEntry(boundedReadDN, map[string][]string{"payload": {boundedReadPayload}})
	reply := ldaptest.Search(packet, row)
	switch filter {
	case "(cn=success)":
		return reply
	case "(cn=denied)", "(cn=cancel)", "(cn=close)":
		done := ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultSuccess)
		entry := reply[:len(reply)-len(done)]
		if filter == "(cn=denied)" {
			return append(entry, ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultInsufficientAccessRights)...)
		}
		seen <- filter
		return entry
	case "(cn=too-many)":
		return ldaptest.Search(packet, row, row)
	default:
		t.Errorf("unexpected search %q", filter)
		return reply
	}
}

func checkBoundedReadAdmission(ctx context.Context, t *testing.T, client *ADClient) {
	t.Helper()
	for _, n := range []int{0, (32 << 20) + 1} {
		got, err := client.BoundedMachineReadContext(ctx, boundedReadRequest("bad-bound"), n)
		if got != nil || err == nil || !strings.Contains(err.Error(), "byte bound") {
			t.Errorf("bound %d returned %v, %v; want local bound error", n, got, err)
		}
	}
	got, err := client.ProxyReadContext(ctx, nil)
	requireBoundedReadStatus(t, got, err, ldap.LDAPResultProtocolError)
	request := boundedReadRequest("pre-canceled")
	t.Run("pre-canceled proxy read", func(t *testing.T) {
		cause := errors.New("caller withdrew before proxy read")
		canceled, cancel := context.WithCancelCause(ctx)
		cancel(cause)
		got, err := client.ProxyReadContext(canceled, request)
		if got != nil || !errors.Is(err, context.Canceled) || !errors.Is(err, cause) {
			t.Errorf("pre-canceled read = %v, %v", got, err)
		}
	})
	t.Run("expired machine read", func(t *testing.T) {
		cause := errors.New("machine read budget exhausted")
		expired, cancel := context.WithDeadlineCause(ctx, time.Now().Add(-time.Second), cause)
		defer cancel()
		got, err := client.BoundedMachineReadContext(expired, request, 1)
		if got != nil || !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, cause) {
			t.Errorf("expired machine read = %v, %v", got, err)
		}
	})
}

func exerciseBoundedReadMatrix(ctx context.Context, t *testing.T, client *ADClient) int {
	t.Helper()
	matrix := []struct {
		name, scenario string
		bound          int
		status         uint16
	}{
		{name: "exact decoded bound", scenario: "success", bound: boundedReadBytes},
		{name: "maximum admissible bound", scenario: "success", bound: 32 << 20},
		{name: "one byte over budget", scenario: "success", bound: boundedReadBytes - 1, status: ldap.LDAPResultAdminLimitExceeded},
		{name: "server denial after entry", scenario: "denied", bound: boundedReadBytes, status: ldap.LDAPResultInsufficientAccessRights},
		{name: "second entry exceeds request record limit", scenario: "too-many", bound: 1 << 20, status: ldap.LDAPResultAdminLimitExceeded},
	}
	for _, tc := range matrix {
		t.Run(tc.name, func(t *testing.T) {
			got, err := client.BoundedMachineReadContext(ctx, boundedReadRequest(tc.scenario), tc.bound)
			if tc.status != ldap.LDAPResultSuccess {
				requireBoundedReadStatus(t, got, err, tc.status)
				return
			}
			requireBoundedReadResult(t, got, err)
		})
	}
	return len(matrix)
}

func checkBoundedReadSuccess(ctx context.Context, t *testing.T, client *ADClient) {
	t.Helper()
	got, err := client.ProxyReadContext(ctx, boundedReadRequest("success"))
	requireBoundedReadResult(t, got, err)
}

func checkInterruptedRead(ctx context.Context, t *testing.T, client *ADClient, seen <-chan string, closeSession bool) {
	t.Helper()
	scenario := "cancel"
	if closeSession {
		scenario = "close"
	}
	cause := errors.New("caller withdrew during machine read")
	readCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	type reply struct {
		result *ldap.SearchResult
		err    error
	}
	done := make(chan reply, 1)
	go func() {
		got, err := client.MachineReadContext(readCtx, boundedReadRequest(scenario))
		done <- reply{got, err}
	}()
	select {
	case filter := <-seen:
		if filter != "(cn="+scenario+")" {
			t.Errorf("observed %q, want %q", filter, scenario)
		}
	case <-ctx.Done():
		<-done
		t.Fatal("interrupted read did not reach peer")
	}
	if closeSession {
		client.Close()
	} else {
		cancel(cause)
	}
	got := <-done
	if closeSession {
		requireBoundedReadStatus(t, got.result, got.err, ldap.ErrorNetwork)
	} else if got.result != nil || !errors.Is(got.err, context.Canceled) || !errors.Is(got.err, cause) {
		t.Fatalf("interrupted read = %v, %v; want cancellation status and cause, and no result", got.result, got.err)
	}
}

func requireBoundedReadResult(t *testing.T, got *ldap.SearchResult, err error) {
	t.Helper()
	if err != nil || got == nil || len(got.Entries) != 1 || len(got.Controls) != 0 || len(got.Referrals) != 0 {
		t.Fatalf("read = %v, %v; want one complete entry", got, err)
	}
	row := got.Entries[0]
	if row.DN != boundedReadDN || len(row.Attributes) != 1 || string(row.GetRawAttributeValue("payload")) != boundedReadPayload {
		t.Fatalf("read row = %v; want the exact projected binary payload", row)
	}
}

func requireBoundedReadStatus(t *testing.T, got *ldap.SearchResult, err error, code uint16) {
	t.Helper()
	if got != nil || !ldap.IsErrorWithCode(err, code) {
		t.Fatalf("read = %v, %v; want no result and LDAP status %d", got, err, code)
	}
}

func TestBoundedReadAndProxySessionNilGuards(t *testing.T) {
	t.Parallel()

	var nilCtx context.Context
	var client ADClient
	if _, err := client.ProxyReadContext(nilCtx, boundedReadRequest("nil")); err == nil {
		t.Fatal("expected error on nil context ProxyReadContext")
	}
	if _, err := client.BoundedMachineReadContext(nilCtx, boundedReadRequest("nil"), 1024); err == nil {
		t.Fatal("expected error on nil context BoundedMachineReadContext")
	}
	var zeroSession ProxyUserSession
	zeroSession.Close()
}
