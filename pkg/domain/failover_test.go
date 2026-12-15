package domain

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

func TestIsRetryableLDAPError(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "connection closed", err: ldap.NewError(ldap.ErrorNetwork, errors.New("connection closed")), want: true},
		{name: "network error", err: syscall.ECONNRESET, want: true},
		{name: "timeout", err: context.DeadlineExceeded, want: true},
		{name: "broken pipe", err: syscall.EPIPE, want: true},
		{name: "non retryable", err: errString("LDAP Result Code 32 \"No Such Object\""), want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isRetryableLDAPError(tc.err); got != tc.want {
				t.Fatalf("isRetryableLDAPError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

func TestWithLDAPFailoverNoClients(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	users, gotErr := d.CompletePOSIXUsers()
	if users != nil || gotErr == nil || !strings.Contains(gotErr.Error(), "no LDAP DC connection available") {
		t.Fatalf("CompletePOSIXUsers() = %#v, %v; want nil and no-client error", users, gotErr)
	}
	groups, gotErr := d.CompletePOSIXGroups()
	if groups != nil || gotErr == nil || !strings.Contains(gotErr.Error(), "no LDAP DC connection available") {
		t.Fatalf("CompletePOSIXGroups() = %#v, %v; want nil and no-client error", groups, gotErr)
	}
}

func TestWithLDAPFailoverAggregatesNonRetryableErrorsAcrossServers(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	first := &ldapclient.ADClient{}
	second := &ldapclient.ADClient{}
	d.dcClients["dc1.testdomain.local"] = first
	d.dcClients["dc2.testdomain.local"] = second

	var calls atomic.Int32
	read, gotErr := withLDAPFailoverTimedContext(context.Background(), d, "user lookup for tool", "tool", func(_ context.Context, client *ldapclient.ADClient) (*ldapclient.UserInfo, error) {
		calls.Add(1)
		switch client {
		case first:
			return &ldapclient.UserInfo{Username: "unpublishable"}, ldap.NewError(ldap.LDAPResultBusy, errors.New("busy"))
		case second:
			return nil, ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("credentials"))
		default:
			return nil, fmt.Errorf("unexpected client %p", client)
		}
	})
	if read.value != nil {
		t.Fatalf("failed LDAP read published partial result: %#v", read.value)
	}
	if gotErr == nil {
		t.Fatal("withLDAPFailover() error = nil, want aggregated failure")
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("withLDAPFailover() calls = %d, want 2", got)
	}
	if !strings.Contains(gotErr.Error(), "failed across 2 LDAP DCs") {
		t.Fatalf("withLDAPFailover() error = %q, want aggregated explanation", gotErr)
	}
	if !strings.Contains(gotErr.Error(), "dc1.testdomain.local") || !strings.Contains(gotErr.Error(), "dc2.testdomain.local") {
		t.Fatalf("withLDAPFailover() error = %q, want explicit failing DC names", gotErr)
	}
	if len(d.dcClients) != 2 {
		t.Fatalf("dcClients len = %d, want 2 after non-retryable error", len(d.dcClients))
	}
}

func TestWithLDAPFailoverReturnsParallelSuccess(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}

	first := &ldapclient.ADClient{}
	second := &ldapclient.ADClient{}
	d.dcClients["dc1.testdomain.local"] = first
	d.dcClients["dc2.testdomain.local"] = second

	read, gotErr := withLDAPFailoverTimedContext(context.Background(), d, "user lookup for tool", "tool", func(ctx context.Context, client *ldapclient.ADClient) (*ldapclient.UserInfo, error) {
		switch client {
		case first:
			<-ctx.Done()
			return nil, ctx.Err()
		case second:
			return &ldapclient.UserInfo{Username: "tool"}, nil
		default:
			return nil, fmt.Errorf("unexpected client %p", client)
		}
	})
	if gotErr != nil {
		t.Fatalf("withLDAPFailover() error = %v, want success", gotErr)
	}
	if read.value == nil || read.value.Username != "tool" {
		t.Fatalf("withLDAPFailover() result = %#v, want username tool", read.value)
	}
}

type errString string

func newFailoverDomain() (*Domain, error) {
	d, err := New(nil, Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err == nil {
		d.router = dcrouter.NewRouter(nil)
	}
	return d, err
}

func requireFailoverDomain(t *testing.T) *Domain {
	t.Helper()
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	if d == nil {
		t.Fatal("failover domain constructor returned nil")
	}
	return d
}

func TestLDAPFailoverCanceledBeforeAdmission(t *testing.T) {
	t.Parallel()
	d := setupFailoverCancellationDomain(t)
	d.dcClients["cached.test"] = &ldapclient.ADClient{}
	cause := errors.New("caller ended directory query")
	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(cause)
		checkLDAPFailoverCanceledBeforeDispatch(ctx, t, d, cause)
	})
	t.Run("expired", func(t *testing.T) {
		ctx, cancel := context.WithDeadlineCause(t.Context(), time.Time{}, cause)
		defer cancel()
		checkLDAPFailoverCanceledBeforeDispatch(ctx, t, d, cause)
	})
}

func TestLDAPFailoverCanceledDuringRecovery(t *testing.T) {
	t.Parallel()
	d := setupFailoverCancellationDomain(t)
	d.router.SeedProtectedLDAP(dcrouter.DC{
		FQDN:  "recover.test",
		IPs:   []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Roles: dcrouter.DCRoleLDAP,
	})
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("caller ended directory recovery")
	recoveries := 0
	d.newLDAPClient = func(ctx context.Context, _ ldapclient.Config) (*ldapclient.ADClient, error) {
		recoveries++
		cancel(cause)
		return nil, ctx.Err()
	}
	checkLDAPFailoverCanceledBeforeDispatch(ctx, t, d, cause)
	if recoveries != 1 {
		t.Fatalf("recovery attempts = %d, want 1", recoveries)
	}
}

func TestLDAPReadHedgeAbandonsUnstartedProbe(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		d := setupFailoverCancellationDomain(t)
		candidate := ldapClientCandidate{fqdn: "probe.test", client: &ldapclient.ADClient{}}
		d.dcClients[candidate.fqdn] = candidate.client
		role := dcrouter.DCRoleLDAP
		first, ok := d.router.BeginAttempt(candidate.fqdn, role)
		if !ok {
			t.Fatal("could not seed backoff")
		}
		d.router.FinishAttempt(first, syscall.ECONNRESET)
		before := d.router.Health(candidate.fqdn, role)
		time.Sleep(time.Until(before.NextProbe))

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result, err := hedgeLDAPReads(ctx, func() (func(context.Context) (bool, error), func()) {
			attempt, release := d.reserveLDAPAttempt(candidate)
			if release == nil {
				t.Fatal("could not reserve the backoff probe")
			}
			abandon := sync.OnceFunc(func() {
				d.router.FinishAttempt(attempt, context.Canceled)
				release()
			})
			t.Cleanup(abandon)
			cancel()
			return func(context.Context) (bool, error) { return true, nil }, abandon
		}, -1)
		if result.Attempts != 0 || result.Value || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled reservation started work: %+v, %v", result, err)
		}
		checkAbandonedLDAPProbe(t, d, candidate, before)
	})
}

func checkAbandonedLDAPProbe(t *testing.T, d *Domain, candidate ldapClientCandidate, before dcrouter.HealthSnapshot) {
	t.Helper()
	if borrowers := d.ldapBorrowers[candidate.client]; borrowers != 0 {
		t.Errorf("unstarted read retained %d client lease(s)", borrowers)
	}
	role := dcrouter.DCRoleLDAP
	if after := d.router.Health(candidate.fqdn, role); after != before {
		t.Errorf("unstarted read published health feedback: before=%+v after=%+v", before, after)
	}
	probe, admitted := d.router.BeginAttempt(candidate.fqdn, role)
	if !admitted {
		t.Fatal("unstarted read retained the health probe")
	}
	d.router.FinishAttempt(probe, context.Canceled)
}

func TestLDAPReadHedgeKeepsStartedAttemptOwnership(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var runs atomic.Int32
	var abandoned []int
	var admissions int
	next := func() (func(context.Context) (bool, error), func()) {
		admissions++
		number := admissions
		if number == 2 {
			cancel()
		}
		return func(context.Context) (bool, error) {
			runs.Add(1)
			return false, syscall.ECONNRESET
		}, func() { abandoned = append(abandoned, number) }
	}
	result, err := hedgeLDAPReads(ctx, next, -1)
	if !errors.Is(err, context.Canceled) || result.Value || result.Attempts != 1 || runs.Load() != 1 {
		t.Fatalf("unexpected canceled failover: result=%+v runs=%d err=%v", result, runs.Load(), err)
	}
	if len(abandoned) != 1 || abandoned[0] != 2 {
		t.Fatalf("abandoned admissions = %v, want only the second", abandoned)
	}
}

func checkLDAPFailoverCanceledBeforeDispatch(ctx context.Context, t *testing.T, d *Domain, cause error) {
	t.Helper()
	var calls atomic.Int32
	read, err := withLDAPFailoverTimedContext(
		ctx,
		d,
		"fixture lookup",
		"redacted",
		func(context.Context, *ldapclient.ADClient) (bool, error) {
			calls.Add(1)
			return true, nil
		},
	)
	if read.value || read.elapsed != 0 || calls.Load() != 0 {
		t.Fatalf("canceled query reached dispatch: result=%v elapsed=%s calls=%d", read.value, read.elapsed, calls.Load())
	}
	if !errors.Is(err, ctx.Err()) || !errors.Is(err, cause) {
		t.Fatalf("query lost status %v or cause %v: %v", ctx.Err(), cause, err)
	}
}

func setupFailoverCancellationDomain(t *testing.T) *Domain {
	t.Helper()
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.Close(); err != nil {
			t.Error(err)
		}
	})
	return d
}

func TestDomainQueryBudgetCancelsAndJoinsWorkers(t *testing.T) {
	t.Parallel()
	d := setupFailoverCancellationDomain(t)
	d.dcClients["dc1.testdomain.local"] = &ldapclient.ADClient{}
	d.dcClients["dc2.testdomain.local"] = &ldapclient.ADClient{}
	d.cfg.DisableLDAPReadHedge = true
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("caller withdrew in-flight directory query")
	entered := make(chan struct{})
	exited := make(chan struct{})
	type queryReply struct {
		value bool
		err   error
	}
	done := make(chan queryReply, 1)
	var attempts atomic.Int32
	go func() {
		attempt := func(ctx context.Context, _ *ldapclient.ADClient) (bool, error) {
			if attempts.Add(1) != 1 {
				return false, errors.New("unexpected second directory attempt")
			}
			defer close(exited)
			close(entered)
			<-ctx.Done()
			return true, ctx.Err()
		}
		read, err := withLDAPFailoverTimedContext(
			ctx,
			d,
			"hung lookup",
			"tool",
			attempt,
		)
		done <- queryReply{value: read.value, err: err}
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("worker not started")
	}
	cancel(cause)
	select {
	case reply := <-done:
		if reply.value || !errors.Is(reply.err, context.Canceled) || !errors.Is(reply.err, cause) {
			t.Errorf("query returned a value or lost cancellation: value=%v error=%v", reply.value, reply.err)
		}
	case <-time.After(time.Second):
		t.Fatal("query not bounded")
	}
	checkCanceledLDAPAttemptDrained(t, d, exited, attempts.Load())
}

func checkCanceledLDAPAttemptDrained(t *testing.T, d *Domain, exited <-chan struct{}, attempts int32) {
	t.Helper()
	select {
	case <-exited:
	default:
		t.Fatal("query returned with leaked worker")
	}
	d.mu.RLock()
	borrowers := len(d.ldapBorrowers)
	d.mu.RUnlock()
	if attempts != 1 || borrowers != 0 {
		t.Fatalf("canceled query replayed or retained a lease: attempts=%d leases=%d", attempts, borrowers)
	}
	for _, host := range []string{"dc1.testdomain.local", "dc2.testdomain.local"} {
		if health := d.router.Health(host, dcrouter.DCRoleLDAP).Status; health != dcrouter.HealthUnknown {
			t.Errorf("cancellation changed endpoint %s health: %s", host, health)
		}
	}
}

func TestLateLDAPFailureCannotRetireReplacement(t *testing.T) {
	d, err := newFailoverDomain()
	if err != nil {
		t.Fatal(err)
	}
	previous := &ldapclient.ADClient{}
	replacement := &ldapclient.ADClient{}
	d.dcClients["127.0.0.1"] = previous
	_, err = withLDAPFailoverTimedContext(context.Background(), d, "generation test", "tool", func(_ context.Context, client *ldapclient.ADClient) (bool, error) {
		if client != previous {
			t.Fatal("wrong generation dispatched")
		}
		d.mu.Lock()
		d.dcClients["127.0.0.1"] = replacement
		d.mu.Unlock()
		return false, syscall.ECONNRESET
	})
	if err == nil {
		t.Fatal("failed lookup succeeded")
	}
	if d.dcClients["127.0.0.1"] != replacement {
		t.Fatal("late failure retired a replacement")
	}
}

func (e errString) Error() string {
	return string(e)
}

func TestPreferredLDAPReadDoesNotFanOut(t *testing.T) {
	d := requireFailoverDomain(t)
	for index := 0; index < 8; index++ {
		d.dcClients[fmt.Sprintf("dc%d.test", index)] = &ldapclient.ADClient{}
	}
	var calls atomic.Int32
	read, err := withLDAPFailoverTimedContext(context.Background(), d, "preferred", "tool", func(context.Context, *ldapclient.ADClient) (int, error) { calls.Add(1); return 7, nil })
	if err != nil || read.value != 7 || calls.Load() != 1 {
		t.Fatalf("value=%d calls=%d error=%v", read.value, calls.Load(), err)
	}
}

func TestLDAPFailoverHasTwoAttemptLimitAndRetainsCauses(t *testing.T) {
	d := requireFailoverDomain(t)
	for index := 0; index < 8; index++ {
		d.dcClients[fmt.Sprintf("dc%d.test", index)] = &ldapclient.ADClient{}
	}
	var calls atomic.Int32
	cause := ldap.NewError(ldap.LDAPResultBusy, errors.New("busy"))
	_, err := withLDAPFailoverTimedContext(context.Background(), d, "bounded", "tool", func(context.Context, *ldapclient.ADClient) (bool, error) { calls.Add(1); return false, cause })
	var typed *ldap.Error
	if calls.Load() != 2 || !errors.Is(err, cause) || !errors.As(err, &typed) {
		t.Fatalf("calls=%d error=%v", calls.Load(), err)
	}
}

func TestSemanticLDAPFailuresDoNotRetry(t *testing.T) {
	for _, code := range []uint16{ldap.LDAPResultInvalidCredentials, ldap.LDAPResultNoSuchObject, ldap.LDAPResultInsufficientAccessRights} {
		d := requireFailoverDomain(t)
		d.dcClients["dc1.test"] = &ldapclient.ADClient{}
		d.dcClients["dc2.test"] = &ldapclient.ADClient{}
		var calls atomic.Int32
		cause := ldap.NewError(code, errors.New("semantic failure"))
		_, err := withLDAPFailoverTimedContext(context.Background(), d, "semantic", "tool", func(context.Context, *ldapclient.ADClient) (bool, error) { calls.Add(1); return false, cause })
		if calls.Load() != 1 || !errors.Is(err, cause) || len(d.dcClients) != 2 {
			t.Fatalf("code=%d calls=%d error=%v", code, calls.Load(), err)
		}
	}
}

func TestCoalescedLDAPSetupAndLateTopologyReplacement(t *testing.T) {
	d := requireFailoverDomain(t)
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	d.newLDAPClient = func(context.Context, ldapclient.Config) (*ldapclient.ADClient, error) {
		if calls.Add(1) == 1 {
			close(entered)
		}
		<-release
		return &ldapclient.ADClient{}, nil
	}
	var workers sync.WaitGroup
	for index := 0; index < 16; index++ {
		workers.Add(1)
		go func() {
			defer workers.Done()
			d.connectLDAPDCContext(context.Background(), d.cfg, AdDC{FQDN: "dc.test"})
		}()
	}
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("setup not started")
	}
	close(release)
	workers.Wait()
	if calls.Load() != 1 || d.dcClients["dc.test"] == nil {
		t.Fatalf("setups=%d clients=%d", calls.Load(), len(d.dcClients))
	}
	previous := d.dcClients["dc.test"]
	d.reconcileLDAPSnapshot(dcrouter.TopologySnapshot{Generation: 2, DCs: []dcrouter.DC{{FQDN: "dc.test", Roles: dcrouter.DCRoleLDAP, IPs: []netip.Addr{netip.MustParseAddr("127.0.0.2")}}}})
	if d.dcClients["dc.test"] != previous {
		t.Fatal("changed IP retired client before replacement")
	}
	replacement := &ldapclient.ADClient{}
	d.dcClients["dc.test"] = replacement
	d.reconcileLDAPSnapshot(dcrouter.TopologySnapshot{Generation: 1})
	if d.dcClients["dc.test"] != replacement {
		t.Fatal("old snapshot retired replacement")
	}
	d.reconcileLDAPSnapshot(dcrouter.TopologySnapshot{Generation: 3})
	if d.dcClients["dc.test"] != nil {
		t.Fatal("removed DC retained")
	}
}

func TestLDAPEndpointReplacementPreservesWorkingClientOnFailure(t *testing.T) {
	d := requireFailoverDomain(t)
	previous := &ldapclient.ADClient{}
	d.dcClients["dc.test"] = previous
	d.ldapEndpoints = map[string]string{"dc.test": "127.0.0.1"}
	desired := AdDC{FQDN: "dc.test", IPs: []netip.Addr{netip.MustParseAddr("127.0.0.2")}}
	d.reconcileLDAPSnapshot(dcrouter.TopologySnapshot{Generation: 1, DCs: []dcrouter.DC{{FQDN: desired.FQDN, IPs: desired.IPs, Roles: dcrouter.DCRoleLDAP}}})
	d.newLDAPClient = func(context.Context, ldapclient.Config) (*ldapclient.ADClient, error) {
		return nil, context.Canceled
	}
	d.connectLDAPDCContext(context.Background(), d.cfg, desired)
	if d.dcClients["dc.test"] != previous || d.ldapEndpoints["dc.test"] != "127.0.0.1" {
		t.Fatal("failed replacement changed working generation")
	}
	replacement := &ldapclient.ADClient{}
	d.newLDAPClient = func(context.Context, ldapclient.Config) (*ldapclient.ADClient, error) {
		return replacement, nil
	}
	d.connectLDAPDCContext(context.Background(), d.cfg, desired)
	if d.dcClients["dc.test"] != replacement || d.ldapEndpoints["dc.test"] != "127.0.0.2" {
		t.Fatal("validated replacement was not published")
	}
}

func TestLDAPBorrowSurvivesRetirementAndReleasesOnce(t *testing.T) {
	d := requireFailoverDomain(t)
	client := &ldapclient.ADClient{}
	d.dcClients["dc.test"] = client
	release, ok := d.borrowLDAPClient(ldapClientCandidate{fqdn: "dc.test", client: client})
	if !ok {
		t.Fatal("current client not borrowed")
	}
	d.retireLDAPCandidate(ldapClientCandidate{fqdn: "dc.test", client: client})
	if !d.ldapRetired[client] || d.ldapBorrowers[client] != 1 {
		t.Fatal("retired borrowed client was destroyed")
	}
	if _, ok := d.borrowLDAPClient(ldapClientCandidate{fqdn: "dc.test", client: client}); ok {
		t.Fatal("retired client borrowed again")
	}
	release()
	release()
	if len(d.ldapRetired) != 0 || len(d.ldapBorrowers) != 0 {
		t.Fatal("retired client lease did not drain exactly once")
	}
}

func TestPrivateGenerationRouterDoesNotAdoptUnvalidatedTopology(t *testing.T) {
	d := requireFailoverDomain(t)
	router := d.router
	router.UpdateDomainSRV([]*net.SRV{{Target: "dc.old.test.", Port: 389}}, func(string) ([]string, error) { return []string{"127.0.0.1"}, nil })
	d.router = router.Fork()
	before := d.router.GetAllDCs()
	router.UpdateDomainSRV([]*net.SRV{{Target: "dc.new.test.", Port: 389}}, func(string) ([]string, error) { return []string{"127.0.0.2"}, nil })
	after := d.router.GetAllDCs()
	if len(before) != 1 || len(after) != 1 || after[0].FQDN != before[0].FQDN || after[0].IPs[0] != before[0].IPs[0] {
		t.Fatalf("private generation adopted desired topology: before=%v after=%v", before, after)
	}
	after[0].IPs[0] = netip.MustParseAddr("192.0.2.9")
	if d.router.GetAllDCs()[0].IPs[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatal("router snapshot exposes mutable endpoint memory")
	}
}

func TestPendingBindCannotPublishAfterTopologyChangeOrStop(t *testing.T) {
	for _, stopDomain := range []bool{false, true} {
		d := requireFailoverDomain(t)
		entered := make(chan struct{})
		release := make(chan struct{})
		d.newLDAPClient = func(ctx context.Context, _ ldapclient.Config) (*ldapclient.ADClient, error) {
			close(entered)
			select {
			case <-release:
				return &ldapclient.ADClient{}, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		done := make(chan struct{})
		go func() { defer close(done); d.connectLDAPDCContext(context.Background(), d.cfg, AdDC{FQDN: "dc.test"}) }()
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("setup not started")
		}
		if stopDomain {
			if err := d.Close(); err != nil {
				t.Fatal(err)
			}
		} else {
			d.reconcileLDAPSnapshot(dcrouter.TopologySnapshot{Generation: 1})
			close(release)
		}
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("setup did not drain")
		}
		if d.dcClients["dc.test"] != nil {
			t.Fatal("obsolete setup published")
		}
	}
}

func TestDirectoryDialerUsesSnapshotAddress(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := listener.Close(); closeErr != nil {
			t.Errorf("close directory dialer listener: %v", closeErr)
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := (DirectoryDialer{dc: AdDC{IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1")}}}).DialContext(ctx, "tcp", net.JoinHostPort("unresolvable.invalid", port))
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := conn.Close(); closeErr != nil {
		t.Errorf("close directory dialer connection: %v", closeErr)
	}
}

func TestPasswordAuthenticationIsSingleAttempt(t *testing.T) {
	for _, cause := range []error{ldap.NewError(ldap.LDAPResultInvalidCredentials, errors.New("invalid")), syscall.ECONNRESET} {
		d := requireFailoverDomain(t)
		d.dcClients["dc1.test"] = &ldapclient.ADClient{}
		d.dcClients["dc2.test"] = &ldapclient.ADClient{}
		var calls atomic.Int32
		err := d.authenticateLDAPOnce(context.Background(), func(context.Context, *ldapclient.ADClient) error { calls.Add(1); return cause })
		if calls.Load() != 1 || !errors.Is(err, cause) {
			t.Fatalf("password attempts=%d error=%v", calls.Load(), err)
		}
		if dcrouter.ClassifyError(cause) == dcrouter.FailureCredentials && d.router.ServiceHealth(dcrouter.DCRoleLDAP).Status != dcrouter.HealthHealthy {
			t.Fatal("credentials marked DC unavailable")
		}
	}
}

func TestDisablingHedgeKeepsSequentialFailover(t *testing.T) {
	d := requireFailoverDomain(t)
	d.cfg.DisableLDAPReadHedge = true
	first, second := &ldapclient.ADClient{}, &ldapclient.ADClient{}
	d.dcClients["dc1.test"], d.dcClients["dc2.test"] = first, second
	read, err := withLDAPFailoverTimedContext(context.Background(), d, "no hedge", "tool", func(_ context.Context, client *ldapclient.ADClient) (bool, error) {
		if client == first {
			return false, ldap.NewError(ldap.LDAPResultBusy, errors.New("busy"))
		}
		return true, nil
	})
	if err != nil || !read.value {
		t.Fatalf("sequential failover: %v", err)
	}
}

func TestConfiguredHedgeRollbackDoesNotStartDelayedAttempt(t *testing.T) {
	var app config.Config
	if err := yaml.Unmarshal([]byte("ldap:\n  disable_read_hedge: true\ndomain:\n  dns_domain: test.local\nkerberos:\n  keytab: test.keytab\n  principal: host/test@TEST.LOCAL\n"), &app); err != nil {
		t.Fatal(err)
	}
	cfg, enabled := BuildConfigFromApp(&app, BootstrapOptions{})
	if !enabled || !cfg.DisableLDAPReadHedge {
		t.Fatal("hedge rollback not propagated")
	}
	d := requireFailoverDomain(t)
	d.cfg = cfg
	d.dcClients["dc1.test"] = &ldapclient.ADClient{}
	d.dcClients["dc2.test"] = &ldapclient.ADClient{}
	var calls atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	_, err := withLDAPFailoverTimedContext(ctx, d, "rollback", "tool", func(ctx context.Context, _ *ldapclient.ADClient) (bool, error) {
		calls.Add(1)
		<-ctx.Done()
		return false, ctx.Err()
	})
	if calls.Load() != 1 || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("attempts=%d error=%v", calls.Load(), err)
	}
}

func TestRecoveryRemainsEnabledWithHealthySurvivor(t *testing.T) {
	d := requireFailoverDomain(t)
	good, _ := d.router.BeginAttempt("good.test", dcrouter.DCRoleLDAP)
	d.router.FinishAttempt(good, nil)
	bad, _ := d.router.BeginAttempt("bad.test", dcrouter.DCRoleLDAP)
	d.router.FinishAttempt(bad, syscall.ECONNRESET)
	if d.router.ServiceHealth(dcrouter.DCRoleLDAP).Status != dcrouter.HealthDegraded || !d.ldapRecoveryNeeded() {
		t.Fatal("healthy survivor disabled failed-DC recovery")
	}
}
