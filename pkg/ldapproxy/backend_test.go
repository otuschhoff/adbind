package ldapproxy

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/ldap/v3"
)

type fixtureSession struct {
	dc, identity    string
	machine         bool
	stale           atomic.Bool
	calls, releases atomic.Int32
	search          func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error)
}

func (s *fixtureSession) DC() string       { return s.dc }
func (s *fixtureSession) Identity() string { return s.identity }
func (s *fixtureSession) IsMachine() bool  { return s.machine }
func (s *fixtureSession) Current() bool    { return !s.stale.Load() }
func (s *fixtureSession) Close()           { s.releases.Add(1) }
func (s *fixtureSession) Search(ctx context.Context, q *ldap.SearchRequest) (*ldap.SearchResult, error) {
	s.calls.Add(1)
	return s.search(ctx, q)
}

func backendFixture(sessions ...readSession) *Backend {
	return &Backend{machine: func() ([]readSession, error) { return sessions, nil }}
}

func backendQuery() Query {
	return Query{BaseDN: "DC=example,DC=test", Scope: 2, Size: 1000, Time: 5, Attributes: []string{"cn"}, Filter: []byte{0x87, 2, 'c', 'n'}}
}

func successfulEntry(value string) *ldap.SearchResult {
	return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN="+value+",DC=example,DC=test", map[string][]string{"cn": {value}})}}
}

func TestExplicitRangeSelectionAndCardinality(t *testing.T) {
	for _, test := range []struct {
		request, response string
		values            []string
		valid             bool
	}{
		{"member;range=2-*", "member;range=2-3", []string{"a", "b"}, true},
		{"member;range=2-3", "member;range=2-*", []string{"a"}, true},
		{"member;range=2-3", "member;range=2-3", []string{"a"}, false},
		{"member;range=2-3", "member;range=3-*", []string{"a"}, false},
		{"member;range=2-3", "member;range=2-*", []string{"a", "b", "c"}, false},
	} {
		q := backendQuery()
		q.Attributes = []string{test.request}
		session := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
			t.Error("explicit range silently triggered a privileged follow-up")
			return nil, nil
		}}
		read := &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=group,DC=example,DC=test", map[string][]string{test.response: test.values})}}
		err := completeRanges(context.Background(), &readLease{readSession: session}, q, read)
		if (err == nil) != test.valid {
			t.Fatal(test, err)
		}
	}
}

func TestRangeCompletionCannotSelectChangedGeneration(t *testing.T) {
	q := backendQuery()
	q.Attributes = []string{"member"}
	session := &fixtureSession{dc: "dc1", machine: true}
	session.search = func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		attribute := "member;range=0-0"
		if request.Scope == ldap.ScopeBaseObject {
			session.stale.Store(true)
			attribute = "member;range=1-*"
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("CN=group,DC=example,DC=test", map[string][]string{attribute: {"member"}})}}, nil
	}
	result, err := backendFixture(session).read(context.Background(), q, nil, nil)
	if err == nil || result != nil || session.releases.Load() != 1 {
		t.Fatal("retired range owner became a complete winner", result, err)
	}
}

func TestReadHedgeThresholdEmptyWinnerAndLoserJoin(t *testing.T) {
	canceled := make(chan struct{})
	first := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
		<-ctx.Done()
		close(canceled)
		return nil, ctx.Err()
	}}
	second := &fixtureSession{dc: "dc2", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return &ldap.SearchResult{}, nil
	}}
	third := &fixtureSession{dc: "dc3", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Error("third DC was queried")
		return nil, errors.New("third")
	}}
	backend := backendFixture(first, second, third)
	start := time.Now()
	result, err := backend.read(context.Background(), backendQuery(), nil, nil)
	if err != nil || len(result.result.Entries) != 0 || result.lease.DC() != "dc2" {
		t.Fatal("first complete empty result did not win", result, err)
	}
	elapsed := time.Since(start)
	if elapsed < 95*time.Millisecond || elapsed > 500*time.Millisecond {
		t.Fatal("100ms hedge timing was not respected", elapsed)
	}
	select {
	case <-canceled:
	default:
		t.Fatal("return preceded loser cancellation/join")
	}
	result.close()
	stats := backend.Snapshot()
	if stats.Attempts != 2 || stats.Hedges != 1 || third.calls.Load() != 0 || first.releases.Load() != 1 || second.releases.Load() != 1 || third.releases.Load() != 1 {
		t.Fatal("bounded attempts/lease ownership mismatch", stats, first.releases.Load(), second.releases.Load(), third.releases.Load())
	}
}

func TestReadRetryAndSemanticFailureSelection(t *testing.T) {
	for _, test := range []struct {
		name     string
		code     uint16
		attempts int32
	}{
		{"busy", 51, 2}, {"unavailable", 52, 2}, {"authorization", 50, 1}, {"no-object", 32, 1}, {"size-limit", 4, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			first := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
				return successfulEntry("partial"), ldap.NewError(test.code, errors.New("do-not-forward-upstream-diagnostic"))
			}}
			second := &fixtureSession{dc: "dc2", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
				return successfulEntry("winner"), nil
			}}
			backend := backendFixture(first, second)
			start := time.Now()
			result, err := backend.read(context.Background(), backendQuery(), nil, nil)
			if time.Since(start) > 80*time.Millisecond {
				t.Fatal("retryable failure waited for hedge timer")
			}
			if first.calls.Load()+second.calls.Load() != test.attempts {
				t.Fatal("semantic failures retried or retryable failures did not retry")
			}
			if test.attempts == 2 {
				if err != nil || result.result.Entries[0].DN != "CN=winner,DC=example,DC=test" {
					t.Fatal(err)
				}
				result.close()
			} else if err == nil || result != nil {
				t.Fatal("partial/error result was accepted")
			}
		})
	}
}

func TestReadDeadlinePreventsLateHedge(t *testing.T) {
	first := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	second := &fixtureSession{dc: "dc2", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Error("late hedge")
		return nil, nil
	}}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	result, err := backendFixture(first, second).read(ctx, backendQuery(), nil, nil)
	if result != nil || !errors.Is(err, context.DeadlineExceeded) || second.calls.Load() != 0 || first.releases.Load() != 1 {
		t.Fatal("deadline/cancellation did not bound attempts", err)
	}
}

func TestUserReadContextsNeverBorrowMachineOrOtherIdentity(t *testing.T) {
	for _, secondKind := range []string{"absent", "authorized", "other-user", "machine", "same-dc"} {
		t.Run(secondKind, func(t *testing.T) {
			var machineCalls atomic.Int32
			backend := &Backend{machine: func() ([]readSession, error) { machineCalls.Add(1); return nil, errors.New("must-not-borrow") }}
			first := &fixtureSession{dc: "dc1", identity: "user-one", search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
				if secondKind == "authorized" {
					<-ctx.Done()
					return nil, ctx.Err()
				}
				return successfulEntry("visible"), nil
			}}
			user := &authorization{identity: "user-one", sessions: []readSession{first}}
			var second *fixtureSession
			if secondKind != "absent" {
				second = &fixtureSession{dc: "dc2", identity: "user-one", search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
					return successfulEntry("visible"), nil
				}}
				if secondKind == "other-user" {
					second.identity = "user-two"
				}
				if secondKind == "machine" {
					second.machine = true
				}
				if secondKind == "same-dc" {
					second.dc = "dc1"
				}
				user.sessions = append(user.sessions, second)
			}
			result, err := backend.read(context.Background(), backendQuery(), user, nil)
			if err != nil {
				t.Fatal(err)
			}
			result.close()
			stats := backend.Snapshot()
			if machineCalls.Load() != 0 || first.releases.Load() != 0 {
				t.Fatal("user read used machine source or closed its bound session")
			}
			if secondKind == "authorized" {
				if stats.Attempts != 2 || stats.HedgeIneligible != 0 || second.calls.Load() != 1 {
					t.Fatal(stats)
				}
			} else if stats.Attempts != 1 || stats.HedgeIneligible != 1 || second != nil && second.calls.Load() != 0 {
				t.Fatal("ineligible user hedge was not reported", stats)
			}
		})
	}
}

func TestCompleteRangesStayOnOwningDCAndPreserveBinary(t *testing.T) {
	first := &fixtureSession{dc: "dc1", machine: true}
	first.search = func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		attr := &ldap.EntryAttribute{Name: "member;range=0-1", ByteValues: [][]byte{[]byte("one"), {0, 255}}}
		if request.Scope == ldap.ScopeBaseObject {
			if !slices.Equal(request.Attributes, []string{"member;range=2-*"}) || request.BaseDN != "CN=group,DC=example,DC=test" {
				t.Fatal("range continuation was not pinned", request)
			}
			attr = &ldap.EntryAttribute{Name: "member;range=2-*", ByteValues: [][]byte{[]byte("three")}}
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "CN=group,DC=example,DC=test", Attributes: []*ldap.EntryAttribute{attr}}}}, nil
	}
	q := backendQuery()
	q.Attributes = []string{"member"}
	q.Filter = []byte{0x87, 6, 'm', 'e', 'm', 'b', 'e', 'r'}
	result, err := backendFixture(first).read(context.Background(), q, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer result.close()
	attr := result.result.Entries[0].Attributes[0]
	if attr.Name != "member" || len(attr.ByteValues) != 3 || !slices.Equal(attr.ByteValues[1], []byte{0, 255}) || first.calls.Load() != 2 {
		t.Fatal("range aggregation was incomplete or altered bytes", attr)
	}
}

func TestUpstreamResultsCannotEscapePolicy(t *testing.T) {
	for _, result := range []*ldap.SearchResult{
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=outside,DC=other,DC=test", map[string][]string{"cn": {"outside"}})}},
		{Entries: []*ldap.Entry{ldap.NewEntry("CN=inside,DC=example,DC=test", map[string][]string{"unicodePwd": {"must-not-forward"}})}},
		{Referrals: []string{"ldap://foreign.invalid/DC=other"}},
		{Entries: []*ldap.Entry{nil}},
	} {
		first := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) { return result, nil }}
		read, err := backendFixture(first).read(context.Background(), backendQuery(), nil, nil)
		if read != nil || err == nil {
			t.Fatal("unsafe result was accepted", result, err)
		}
	}
}
