package ldapproxy

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

func TestWireSearchOnlyEmitsCompleteWinnerAndSanitizedErrors(t *testing.T) {
	for _, failed := range []bool{false, true} {
		t.Run(map[bool]string{false: "winner", true: "failed"}[failed], func(t *testing.T) {
			server := prepare(t, "127.0.0.1", true)
			first := &fixtureSession{dc: "dc1", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
				return successfulEntry("losing-partial"), ldap.NewError(ldap.LDAPResultUnavailable, errors.New("secret-upstream-diagnostic"))
			}}
			second := &fixtureSession{dc: "dc2", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
				if failed {
					return successfulEntry("also-partial"), ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("secret-upstream-diagnostic"))
				}
				return successfulEntry("winner"), nil
			}}
			server.backend = backendFixture(first, second)
			client := dial(t, fixture(t, server))
			request := search("DC=example,DC=test", "(cn=*)", "cn")
			result, err := client.Search(request)
			if failed {
				if err == nil || strings.Contains(err.Error(), "secret-upstream") || result != nil && len(result.Entries) != 0 {
					t.Fatal("partial data or diagnostic leaked", result, err)
				}
			} else if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("cn") != "winner" {
				t.Fatal("winner stream contained losing entries", result, err)
			}
		})
	}
}

func TestWirePagingPinsDCConnectionQueryAndGeneration(t *testing.T) {
	var sourceCalls atomic.Int32
	first := &fixtureSession{dc: "dc1", machine: true}
	first.search = func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		control, err := fixturePagingControl(request.Controls)
		if err != nil {
			t.Error(err)
			return nil, err
		}
		result := successfulEntry("first")
		page := ldap.NewControlPaging(2)
		if len(control.Cookie) == 0 {
			page.SetCookie([]byte("upstream-opaque-state"))
		} else {
			if !slices.Equal(control.Cookie, []byte("upstream-opaque-state")) {
				t.Error("client cookie forwarded instead of owning DC cookie", control.Cookie)
				return nil, errors.New("unexpected paging cookie")
			}
			result = successfulEntry("last")
			if control.PagingSize == 0 {
				result = &ldap.SearchResult{}
			}
		}
		result.Controls = []ldap.Control{page}
		return result, nil
	}
	second := &fixtureSession{dc: "dc2", machine: true, search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		t.Error("continuation switched DC")
		return nil, nil
	}}
	server := prepare(t, "127.0.0.1", true)
	server.backend = &Backend{machine: func() ([]readSession, error) { sourceCalls.Add(1); return []readSession{first, second}, nil }}
	address := fixture(t, server)
	client := dial(t, address)
	request := search("DC=example,DC=test", "(cn=*)", "cn")
	control := ldap.NewControlPaging(1)
	request.Controls = []ldap.Control{control}
	result, err := client.Search(request)
	if err != nil || len(result.Entries) != 1 {
		t.Fatal(result, err)
	}
	page := requireFixturePagingControl(t, result.Controls)
	if len(page.Cookie) != 32 || slices.Equal(page.Cookie, []byte("upstream-opaque-state")) {
		t.Fatal("upstream cursor was not wrapped", page.Cookie)
	}
	control.SetCookie(slices.Clone(page.Cookie))
	other := dial(t, address)
	_, err = other.Search(request)
	assertCode(t, err, 53)
	if closeErr := other.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	request.Filter = "(cn=changed)"
	_, err = client.Search(request)
	assertCode(t, err, 53)
	request.Filter = "(cn=*)"
	result, err = client.Search(request)
	if err != nil || len(result.Entries) != 1 || result.Entries[0].GetAttributeValue("cn") != "last" {
		t.Fatal("pinned continuation failed", result, err)
	}
	if len(requireFixturePagingControl(t, result.Controls).Cookie) != 0 {
		t.Fatal("pinned continuation returned a cookie")
	}
	_, err = client.Search(request)
	assertCode(t, err, 53)
	waitCache(t, func() bool { return first.releases.Load() != 0 })
	if sourceCalls.Load() != 1 || first.calls.Load() != 2 || second.calls.Load() != 0 || first.releases.Load() != 1 {
		t.Fatal("continuation reraced/reborrowed or retained its lease", sourceCalls.Load(), first.calls.Load(), first.releases.Load())
	}
}

func TestPagingRebindAndDeadOwnerNeverFallBack(t *testing.T) {
	for _, rebind := range []bool{false, true} {
		t.Run(map[bool]string{false: "dead-owner", true: "rebind"}[rebind], func(t *testing.T) {
			server := prepare(t, "127.0.0.1", true)
			session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
				page := ldap.NewControlPaging(1)
				control, err := fixturePagingControl(request.Controls)
				if err != nil {
					t.Error(err)
					return nil, err
				}
				if control.PagingSize != 0 {
					page.SetCookie([]byte("cursor"))
				}
				return &ldap.SearchResult{Controls: []ldap.Control{page}}, nil
			}}
			server.backend = backendFixture(session)
			client := dial(t, fixture(t, server))
			request := search("DC=example,DC=test", "(cn=*)", "cn")
			control := ldap.NewControlPaging(1)
			request.Controls = []ldap.Control{control}
			result, err := client.Search(request)
			if err != nil {
				t.Fatal(err)
			}
			control.SetCookie(requireFixturePagingControl(t, result.Controls).Cookie)
			if rebind {
				assertCode(t, client.Bind("user@example.test", "synthetic"), 52)
				if anonymousBindErr := client.UnauthenticatedBind(""); anonymousBindErr != nil {
					t.Fatal(anonymousBindErr)
				}
			} else {
				session.stale.Store(true)
			}
			_, err = client.Search(request)
			if rebind {
				assertCode(t, err, 53)
			} else {
				assertCode(t, err, 52)
			}
			if server.backend.Snapshot().Reads != 1 {
				t.Fatal("expired context reraced its continuation")
			}
		})
	}
}

func TestWireUserFixtureDoesNotExposeMachineContextAfterFailedBind(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	var machineCalls atomic.Int32
	server.backend = &Backend{machine: func() ([]readSession, error) { machineCalls.Add(1); return nil, errors.New("unexpected machine read") }}
	session := &fixtureSession{dc: "dc1", identity: "user-one", search: func(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error) {
		return successfulEntry("user-visible"), nil
	}}
	user := &authorization{identity: "user-one", sessions: []readSession{session}}
	client := dial(t, fixtureAuthorized(t, server, user))
	result, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn"))
	if err != nil || len(result.Entries) != 1 {
		t.Fatal(result, err)
	}
	assertCode(t, client.Bind("other@example.test", "synthetic"), 52)
	_, err = client.Search(search("DC=example,DC=test", "(cn=*)", "cn"))
	assertCode(t, err, 50)
	if machineCalls.Load() != 0 || session.releases.Load() != 1 || server.backend.Snapshot().HedgeIneligible != 1 {
		t.Fatal("user fixture gained machine privileges or multiplied binds")
	}
}

func TestWirePagingTotalsAndUnknownControlsFailExplicitly(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	session := &fixtureSession{dc: "dc1", machine: true, search: func(_ context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
		control, err := fixturePagingControl(request.Controls)
		if err != nil {
			t.Error(err)
			return nil, err
		}
		page := ldap.NewControlPaging(2)
		if len(control.Cookie) == 0 {
			page.SetCookie([]byte("cursor"))
		}
		result := successfulEntry("one")
		if control.PagingSize == 0 {
			result = &ldap.SearchResult{}
		}
		result.Controls = []ldap.Control{page}
		return result, nil
	}}
	server.backend = backendFixture(session)
	client := dial(t, fixture(t, server))
	request := search("DC=example,DC=test", "(cn=*)", "cn")
	request.SizeLimit = 1
	page := ldap.NewControlPaging(1)
	request.Controls = []ldap.Control{page}
	result, err := client.Search(request)
	if err != nil {
		t.Fatal(err)
	}
	page.SetCookie(requireFixturePagingControl(t, result.Controls).Cookie)
	result, err = client.Search(request)
	assertCode(t, err, 4)
	if result != nil && len(result.Entries) != 0 {
		t.Fatal("total size overflow leaked partial page")
	}
	request.Controls = []ldap.Control{ldap.NewControlString("1.2.3.4", false, "opaque")}
	_, err = client.Search(request)
	assertCode(t, err, 12)
}

func TestWiredBackendAbandonRebindAndDeadlineJoin(t *testing.T) {
	for _, mode := range []string{"abandon", "rebind", "deadline"} {
		t.Run(mode, func(t *testing.T) {
			server := prepare(t, "127.0.0.1", true)
			if mode == "deadline" {
				server.limits.RequestTimeout = 30 * time.Millisecond
			}
			started, joined := make(chan struct{}), make(chan struct{})
			session := &fixtureSession{dc: "dc1", machine: true, search: func(ctx context.Context, _ *ldap.SearchRequest) (*ldap.SearchResult, error) {
				close(started)
				<-ctx.Done()
				defer close(joined)
				return successfulEntry("late-partial"), ctx.Err()
			}}
			server.backend = backendFixture(session)
			conn := rawDial(t, fixture(t, server))
			if _, err := conn.Write(wireSearch(t, 1)); err != nil {
				t.Fatal(err)
			}
			<-started
			switch mode {
			case "abandon":
				op := ber.Encode(ber.ClassApplication, ber.TypePrimitive, 16, nil, "abandon")
				op.Data.Write([]byte{1})
				writeWire(t, conn, envelope(2, op).Bytes())
			case "rebind":
				op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 0, nil, "bind")
				op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, 2, 3, "version"))
				op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, 4, "user", "name"))
				op.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "synthetic", "password"))
				writeWire(t, conn, envelope(2, op).Bytes())
				reply(t, conn, 2, 52)
			case "deadline":
				reply(t, conn, 1, 3)
			}
			select {
			case <-joined:
			case <-time.After(time.Second):
				t.Fatal("cancellation did not join the wired producer")
			}
			if deadlineErr := conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); deadlineErr != nil {
				t.Fatal(deadlineErr)
			}
			var output [1]byte
			if n, err := conn.Read(output[:]); n != 0 || err == nil {
				t.Fatal("canceled or partial wired result leaked")
			}
		})
	}
}
