//go:build linux

package automount

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/config"
)

type sessionFixture struct {
	dc, identity string
	machine      bool
	current      atomic.Bool
	closed       atomic.Int32
	requests     []*ldap.SearchRequest
	root         *ldap.Entry
	entries      []*ldap.Entry
	scans        int
	hook         func(context.Context, *ldap.SearchRequest, *ldap.SearchResult) (*ldap.SearchResult, error)
}

func fixtureSession(count int) *sessionFixture {
	root, entries := hierarchy("rfc2307bis", fixtureBase, count)
	s := &sessionFixture{dc: "dc.example.test", identity: "MACHINE$@EXAMPLE.TEST", machine: true, root: root, entries: entries}
	s.current.Store(true)
	return s
}

func (s *sessionFixture) DC() string       { return s.dc }
func (s *sessionFixture) Identity() string { return s.identity }
func (s *sessionFixture) IsMachine() bool  { return s.machine }
func (s *sessionFixture) Current() bool    { return s.current.Load() }
func (s *sessionFixture) Close()           { s.closed.Add(1) }

func fixturePage(controls []ldap.Control) (*ldap.ControlPaging, error) {
	if len(controls) != 1 {
		return nil, fmt.Errorf("expected one paging control, got %d", len(controls))
	}
	page, ok := controls[0].(*ldap.ControlPaging)
	if !ok || page == nil {
		return nil, fmt.Errorf("expected paging control, got %T", controls[0])
	}
	return page, nil
}

func (s *sessionFixture) Search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	s.requests = append(s.requests, request)
	result := &ldap.SearchResult{}
	if request.Scope == ldap.ScopeBaseObject {
		s.scans++
		result.Entries = []*ldap.Entry{s.root}
	} else {
		pageResult, err := s.pageResult(request.Controls)
		if err != nil {
			return nil, err
		}
		result = pageResult
	}
	if s.hook != nil {
		return s.hook(ctx, request, result)
	}
	return result, nil
}

func (s *sessionFixture) pageResult(controls []ldap.Control) (*ldap.SearchResult, error) {
	page, err := fixturePage(controls)
	if err != nil {
		return nil, err
	}
	offset := 0
	if len(page.Cookie) != 0 {
		offset, err = strconv.Atoi(string(page.Cookie))
		if err != nil || offset < 0 || offset > len(s.entries) {
			return nil, fmt.Errorf("invalid fixture paging offset %q", page.Cookie)
		}
	}
	end := len(s.entries)
	if uint64(page.PagingSize) < uint64(end-offset) {
		end = offset + int(page.PagingSize)
	}
	count, err := fixturePagingCount(len(s.entries))
	if err != nil {
		return nil, err
	}
	response := ldap.NewControlPaging(count)
	if end < len(s.entries) {
		response.Cookie = []byte(strconv.Itoa(end))
	}

	return &ldap.SearchResult{Entries: s.entries[offset:end], Controls: []ldap.Control{response}}, nil
}

func fixturePagingCount(count int) (uint32, error) {
	if count < 0 || int64(count) > 1<<32-1 {
		return 0, fmt.Errorf("invalid LDAP fixture result count %d", count)
	}
	return uint32(count), nil
}

func TestFixtureSessionRejectsMalformedPaging(t *testing.T) {
	for _, test := range []struct {
		name     string
		controls []ldap.Control
	}{
		{"missing", nil},
		{"wrong-type", []ldap.Control{ldap.NewControlString("1.2.3", false, "")}},
		{"negative-offset", []ldap.Control{&ldap.ControlPaging{PagingSize: 1, Cookie: []byte("-1")}}},
		{"invalid-offset", []ldap.Control{&ldap.ControlPaging{PagingSize: 1, Cookie: []byte("bad")}}},
		{"out-of-range", []ldap.Control{&ldap.ControlPaging{PagingSize: 1, Cookie: []byte("100000")}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := &ldap.SearchRequest{Scope: ldap.ScopeWholeSubtree, Controls: test.controls}
			if result, err := fixtureSession(1).Search(t.Context(), request); result != nil || err == nil {
				t.Fatal("invalid paging accepted", result, err)
			}
		})
	}
}

func readerConfig(t *testing.T, fields string) *config.Config {
	t.Helper()
	cfg, err := config.ParseOfflineConfigPlan([]byte("domain: {dns_domain: example.test}\n" +
		"automount_sync: {enabled: true, base_dn: '" + fixtureBase + "', allowed_mount_roots: [/srv]}\n" + fields))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func fixtureReader(t *testing.T, s *sessionFixture, fields string) *Reader {
	t.Helper()
	r, err := NewReader(readerConfig(t, fields), func(context.Context) (Session, error) { return s, nil })
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestReaderCompleteDoubleScansMoreThanOneThousandEntries(t *testing.T) {
	for _, test := range []struct {
		fields string
		size   int
		pages  int
	}{
		{"", 500, 3},
		{"ldap: {page_size: 1000}\n", 1000, 2},
		{"ldap: {page_size: 5000}\n", 1000, 2},
		{"ldap: {page_size: 123}\n", 123, 9},
		{"ldap: {page_size: 0}\n", 500, 3},
	} {
		t.Run(fmt.Sprintf("size-%d-%s", test.size, test.fields), func(t *testing.T) {
			s := fixtureSession(1001)
			r := fixtureReader(t, s, test.fields)
			snapshot, err := r.Read(t.Context())
			if err != nil || snapshot == nil || len(snapshot.Maps[0].Entries) != 1001 || s.scans != 2 ||
				len(s.requests) != 2*(test.pages+1) || s.closed.Load() != 1 ||
				snapshot.DC != s.dc || snapshot.Identity != s.identity || snapshot.SourceHash == ([32]byte{}) {
				t.Fatal("incomplete/incorrect paged snapshot", err, s.scans, len(s.requests))
			}
			for _, request := range s.requests {
				if request.BaseDN != fixtureBase || request.DerefAliases != ldap.NeverDerefAliases || request.TypesOnly {
					t.Fatal("read escaped policy scope or dereferenced aliases")
				}
				if request.Scope == ldap.ScopeWholeSubtree {
					page, pageErr := fixturePage(request.Controls)
					if pageErr != nil || request.Filter != snapshotFilter || !slices.Equal(request.Attributes, snapshotAttributes()) ||
						int64(page.PagingSize) != int64(test.size) ||
						request.SizeLimit != MaxObjects+1 {
						t.Fatal("request lost bounding, projection or incompatible-profile detection", request)
					}
				}
			}
		})
	}
}

func TestReaderDiscardsAllPartialOperationalFailures(t *testing.T) {
	for name, hook := range map[string]func(context.Context, *ldap.SearchRequest, *ldap.SearchResult) (*ldap.SearchResult, error){
		"nil-result": func(context.Context, *ldap.SearchRequest, *ldap.SearchResult) (*ldap.SearchResult, error) {
			return nil, nil
		},
		"referral": func(_ context.Context, _ *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			r.Referrals = []string{"ldap://outside.example.test"}
			return r, nil
		},
		"root-missing": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeBaseObject {
				r.Entries = nil
			}
			return r, nil
		},
		"root-multiple": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeBaseObject {
				r.Entries = append(r.Entries, r.Entries[0])
			}
			return r, nil
		},
		"root-control": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeBaseObject {
				r.Controls = []ldap.Control{ldap.NewControlPaging(1)}
			}
			return r, nil
		},
		"no-page-control": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeWholeSubtree {
				r.Controls = nil
			}
			return r, nil
		},
		"duplicate-page-control": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeWholeSubtree {
				r.Controls = append(r.Controls, r.Controls[0])
			}
			return r, nil
		},
		"unknown-control": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeWholeSubtree {
				r.Controls = []ldap.Control{ldap.NewControlString("1.2.3", false, "")}
			}
			return r, nil
		},
		"long-cookie": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeWholeSubtree {
				page, err := fixturePage(r.Controls)
				if err != nil {
					return nil, err
				}
				page.Cookie = make([]byte, 4097)
			}
			return r, nil
		},
		"repeated-cookie": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeWholeSubtree {
				page, err := fixturePage(r.Controls)
				if err != nil {
					return nil, err
				}
				page.Cookie = []byte("500")
			}
			return r, nil
		},
		"no-progress": func(_ context.Context, q *ldap.SearchRequest, r *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeWholeSubtree {
				r.Entries = nil
				page, err := fixturePage(r.Controls)
				if err != nil {
					return nil, err
				}
				page.Cookie = []byte("next")
			}
			return r, nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := fixtureSession(1001)
			s.hook = hook
			snapshot, err := fixtureReader(t, s, "").Read(t.Context())
			if snapshot != nil || err == nil || s.closed.Load() != 1 {
				t.Fatal("partial/invalid search was accepted or lease leaked", err)
			}
		})
	}
	for _, code := range []uint16{ldap.LDAPResultSizeLimitExceeded, ldap.LDAPResultTimeLimitExceeded, ldap.LDAPResultAdminLimitExceeded, ldap.LDAPResultReferral, ldap.LDAPResultInsufficientAccessRights} {
		s := fixtureSession(1001)
		s.hook = func(_ context.Context, _ *ldap.SearchRequest, result *ldap.SearchResult) (*ldap.SearchResult, error) {
			if len(s.requests) == 3 {
				return result, ldap.NewError(code, errors.New("synthetic partial result"))
			}
			return result, nil
		}
		if snapshot, err := fixtureReader(t, s, "").Read(t.Context()); snapshot != nil || !ldap.IsErrorWithCode(err, code) {
			t.Fatal("mid-page LDAP error lost or became partial success", code, err)
		}
	}
}

func TestReaderRetirementFailoverAndCancellationNeverContinueCookies(t *testing.T) {
	for _, cause := range []string{"retired", "dc-changed", "identity-changed", "transport", "canceled"} {
		t.Run(cause, func(t *testing.T) {
			s := fixtureSession(1001)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			s.hook = func(_ context.Context, _ *ldap.SearchRequest, result *ldap.SearchResult) (*ldap.SearchResult, error) {
				if len(s.requests) == 3 {
					switch cause {
					case "retired":
						s.current.Store(false)
					case "dc-changed":
						s.dc = "other.example.test"
					case "identity-changed":
						s.identity = "OTHER$@EXAMPLE.TEST"
					case "transport":
						return result, ldap.NewError(ldap.ErrorNetwork, errors.New("synthetic disconnect"))
					case "canceled":
						cancel()
					}
				}
				return result, nil
			}
			borrows := 0
			r, err := NewReader(readerConfig(t, ""), func(context.Context) (Session, error) { borrows++; return s, nil })
			if err != nil {
				t.Fatal(err)
			}
			if snapshot, err := r.Read(ctx); snapshot != nil || err == nil || borrows != 1 || len(s.requests) != 3 || s.closed.Load() != 1 {
				t.Fatal("paging continued/reborrowed after losing pinned authority", cause, err, borrows, len(s.requests))
			}
			fresh := fixtureSession(1001)
			r.borrow = func(context.Context) (Session, error) { return fresh, nil }
			if _, err := r.Read(t.Context()); err != nil {
				t.Fatal("new cycle retained old connection cookie", err)
			}
			page, pageErr := fixturePage(fresh.requests[1].Controls)
			if pageErr != nil || len(page.Cookie) != 0 {
				t.Fatal("new cycle retained old connection cookie", pageErr)
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s := fixtureSession(0)
	if snapshot, err := fixtureReader(t, s, "").Read(ctx); snapshot != nil || !errors.Is(err, context.Canceled) || len(s.requests) != 0 {
		t.Fatal("pre-canceled read acquired authority or produced success", err)
	}
}

func TestReaderStableScanRetriesAreBounded(t *testing.T) {
	for _, stabilize := range []bool{false, true} {
		s := fixtureSession(1)
		s.hook = func(_ context.Context, q *ldap.SearchRequest, result *ldap.SearchResult) (*ldap.SearchResult, error) {
			if q.Scope == ldap.ScopeBaseObject {
				version := s.scans
				if stabilize {
					version = min(version, 3)
				}

				set(s.entries[3], "automountInformation", fmt.Sprintf("server:/version-%d", version))
			}
			return result, nil
		}
		snapshot, err := fixtureReader(t, s, "").Read(t.Context())
		if s.scans != 4 || (stabilize && (snapshot == nil || err != nil)) || (!stabilize && (snapshot != nil || !errors.Is(err, ErrUnstable))) {
			t.Fatal("stable comparison retry contract violated", stabilize, s.scans, err)
		}
	}
}

func TestReaderResourceLimitsRejectWholeCandidate(t *testing.T) {
	for _, scenario := range []string{"objects", "bytes", "page"} {
		t.Run(scenario, func(t *testing.T) {
			count := MaxObjects - 2
			if scenario == "bytes" {
				count = 520
			}
			if scenario == "page" {
				count = 500
			}
			s := fixtureSession(count)
			if scenario == "bytes" {
				for _, entry := range s.entries[3:] {
					set(entry, "automountInformation", strings.Repeat("x", MaxValueBytes))
				}
			}
			if scenario == "page" {
				s.hook = func(_ context.Context, q *ldap.SearchRequest, result *ldap.SearchResult) (*ldap.SearchResult, error) {
					if q.Scope == ldap.ScopeWholeSubtree {
						result.Entries = append(result.Entries, result.Entries[0])
					}
					return result, nil
				}
			}
			want := ErrLimit
			if scenario == "page" {
				want = ErrPaging
			}
			if snapshot, err := fixtureReader(t, s, "").Read(t.Context()); snapshot != nil || !errors.Is(err, want) || s.closed.Load() != 1 {
				t.Fatal("resource exhaustion returned a partial desired state", err)
			}
		})
	}
}

func TestReaderBoundsSessionEligibilityAndExclusiveCycles(t *testing.T) {
	for _, cause := range []string{"user", "obsolete", "empty-dc", "empty-identity"} {
		s := fixtureSession(0)
		switch cause {
		case "user":
			s.machine = false
		case "obsolete":
			s.current.Store(false)
		case "empty-dc":
			s.dc = ""
		case "empty-identity":
			s.identity = ""
		}
		if snapshot, err := fixtureReader(t, s, "").Read(t.Context()); snapshot != nil || !errors.Is(err, ErrSession) || len(s.requests) != 0 || s.closed.Load() != 1 {
			t.Fatal("ineligible session was searched or leaked", cause, err)
		}
	}
	s := fixtureSession(1)
	started := make(chan struct{})
	s.hook = func(ctx context.Context, _ *ldap.SearchRequest, _ *ldap.SearchResult) (*ldap.SearchResult, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	r := fixtureReader(t, s, "")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { _, err := r.Read(ctx); done <- err }()
	<-started
	if snapshot, err := r.Read(t.Context()); snapshot != nil || !errors.Is(err, ErrBusy) {
		t.Fatal("overlapping cycle was admitted", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if s.closed.Load() != 1 {
		t.Fatal("cancel did not release session")
	}
}

func TestReaderHierarchyIsolationAndEmptyMaster(t *testing.T) {
	for _, base := range []string{fixtureBase, "OU=Other,OU=Automount,DC=example,DC=test"} {
		s := fixtureSession(0)
		s.root, s.entries = hierarchy("rfc2307bis", base, 1)
		cfg := readerConfig(t, "")
		cfg.AutomountSync.BaseDN = base
		r, err := NewReader(cfg, func(context.Context) (Session, error) { return s, nil })
		if err != nil {
			t.Fatal(err)
		}
		snapshot, err := r.Read(t.Context())
		if err != nil || snapshot.BaseDN != base || len(snapshot.Maps) != 2 {
			t.Fatal("sibling hierarchy failed", err)
		}
		for _, q := range s.requests {
			if q.BaseDN != base {
				t.Fatal("reader queried another hierarchy", q.BaseDN)
			}
		}
		otherRoot, otherEntries := hierarchy("rfc2307bis", fixtureBase, 1)
		if base != fixtureBase {
			s.root, s.entries = otherRoot, otherEntries
			if snapshot, err := r.Read(t.Context()); snapshot != nil || err == nil {
				t.Fatal("out-of-tree directory reply accepted")
			}
		}
	}
	s := fixtureSession(0)
	s.entries = s.entries[:1]
	if snapshot, err := fixtureReader(t, s, "").Read(t.Context()); snapshot == nil || err != nil || len(snapshot.Maps[0].Entries) != 0 {
		t.Fatal("complete empty master could not be observed", err)
	}
	s.entries = nil
	if snapshot, err := fixtureReader(t, s, "").Read(t.Context()); snapshot != nil || err == nil {
		t.Fatal("missing master became empty desired state")
	}
}

func TestRemovalEvidenceRequiresSeparateScheduledCompleteReads(t *testing.T) {
	s := fixtureSession(0)
	r := fixtureReader(t, s, "")
	read := func() *Snapshot {
		t.Helper()
		snapshot, err := r.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	first := read()
	if confirmed, err := r.ConfirmRemovals(first, []string{"srv-team.mount", "srv-team.automount"}, true); confirmed || err != nil {
		t.Fatal("first observation confirmed removal", err)
	}
	second := read()
	if confirmed, err := r.ConfirmRemovals(second, []string{"srv-team.automount", "srv-team.mount"}, true); !confirmed || err != nil {
		t.Fatal("same removal set in second scheduled cycle was not confirmed", err)
	}
	if confirmed, err := r.ConfirmRemovals(second, []string{"srv-team.mount"}, true); confirmed || err == nil {
		t.Fatal("same snapshot counted as another cycle")
	}
	if confirmed, err := r.ConfirmRemovals(second, []string{"srv-team.mount"}, true); confirmed || err == nil {
		t.Fatal("duplicate rejection allowed the same snapshot to be rearmed")
	}
	third := read()
	if confirmed, err := r.ConfirmRemovals(third, []string{"srv-team.mount"}, true); confirmed || err != nil {
		t.Fatal("confirmation error did not reset evidence", err)
	}
	manual := read()
	if confirmed, err := r.ConfirmRemovals(manual, []string{"srv-team.mount"}, false); confirmed || err != nil {
		t.Fatal("manual cycle confirmed removal", err)
	}
	if confirmed, err := r.ConfirmRemovals(manual, []string{"srv-team.mount"}, true); confirmed || err == nil {
		t.Fatal("manual observation was relabeled as a scheduled cycle")
	}
	afterManual := read()
	if confirmed, err := r.ConfirmRemovals(afterManual, []string{"srv-team.mount"}, true); confirmed || err != nil {
		t.Fatal("manual observation advanced scheduled evidence", err)
	}
	s.hook = func(context.Context, *ldap.SearchRequest, *ldap.SearchResult) (*ldap.SearchResult, error) {
		return nil, errors.New("synthetic failed cycle")
	}
	if snapshot, err := r.Read(t.Context()); snapshot != nil || err == nil {
		t.Fatal("failed cycle accepted")
	}
	if confirmed, err := r.ConfirmRemovals(afterManual, []string{"srv-team.mount"}, true); confirmed || err == nil {
		t.Fatal("pre-failure snapshot remained eligible")
	}
	s.hook = nil
	afterError := read()
	if confirmed, err := r.ConfirmRemovals(afterError, []string{"srv-team.mount"}, true); confirmed || err != nil {
		t.Fatal("failed cycle did not reset evidence", err)
	}
	if confirmed, err := r.ConfirmRemovals(read(), nil, false); !confirmed || err != nil {
		t.Fatal("empty removal set was made destructive", err)
	}
	for _, invalidate := range []func(){
		r.ResetRemovalEvidence,
		func() {
			//lint:ignore SA1012 Exercise nil-context refusal and removal-evidence invalidation.
			_, _ = r.Read(nil) //nolint:staticcheck // SA1012: intentionally verify nil-context refusal.
		},
	} {
		snapshot := read()
		invalidate()
		if confirmed, err := r.ConfirmRemovals(snapshot, []string{"srv-team.mount"}, true); confirmed || err == nil {
			t.Fatal("invalidated snapshot rearmed publication/failure evidence", err)
		}
	}
}

func TestReaderConstructorAndBorrowFailures(t *testing.T) {
	cfg := readerConfig(t, "")
	for _, mutate := range []func(*config.Config){
		func(c *config.Config) { c.AutomountSync.Enabled = false },
		func(c *config.Config) { c.AutomountSync.Schema = "invalid" },
		func(c *config.Config) { c.LDAP.PageSize = -1 },
	} {
		next := cfg.Snapshot()
		mutate(next)
		if r, err := NewReader(next, func(context.Context) (Session, error) { return nil, nil }); r != nil || err == nil {
			t.Fatal("invalid reader configuration accepted")
		}
	}
	if r, err := NewReader(nil, nil); r != nil || err == nil {
		t.Fatal("nil construction accepted")
	}
	for _, returnSession := range []bool{false, true} {
		s := fixtureSession(0)
		r, err := NewReader(cfg, func(context.Context) (Session, error) {
			if returnSession {
				return s, errors.New("borrow failed")
			}
			return nil, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if snapshot, err := r.Read(t.Context()); snapshot != nil || err == nil || returnSession && s.closed.Load() != 1 {
			t.Fatal("borrow failure leaked or became success", err)
		}
	}
	if snapshot, err := (*Reader)(nil).Read(t.Context()); snapshot != nil || err == nil {
		t.Fatal("nil reader accepted")
	}
	r := fixtureReader(t, fixtureSession(0), "")
	//lint:ignore SA1012 Verify that nil context cannot provide directory authority.
	if snapshot, err := r.Read(nil); snapshot != nil || err == nil { //nolint:staticcheck // SA1012: nil cannot authorize source reads.
		t.Fatal("nil context accepted")
	}
	if session, err := DomainSessions(nil)(t.Context()); session != nil || err == nil {
		t.Fatal("nil domain provided authority")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	<-ctx.Done()
	if session, err := DomainSessions(nil)(ctx); session != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired lease attempt acquired authority", err)
	}
	for _, ids := range [][]string{{""}, {"one", "one"}, {strings.Repeat("x", 4097)}, make([]string, maxRemovalIdentifiers+1)} {
		snapshot, err := r.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		if confirmed, err := r.ConfirmRemovals(snapshot, ids, true); confirmed || err == nil {
			t.Fatal("invalid removal evidence accepted")
		}
	}
}
