package handlers

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/ldap/v3"
)

func closeHandlerFixture(t *testing.T, closeResource func() error) {
	t.Helper()
	if err := closeResource(); err != nil {
		t.Errorf("close handler fixture: %v", err)
	}
}

func productionQueryHandler(t *testing.T) *Handler {
	t.Helper()
	stores := persist.NewOwner(nil)
	if _, err := stores.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeHandlerFixture(t, stores.Close) })
	entries := []*ldap.Entry{
		ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
			"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uidNumber": {"1001"}, "gidNumber": {"2001"},
			"objectSid": {"S-1-5-21-5-7-6-1001"}, "memberOf": {"CN=extra,DC=example,DC=test"},
		}),
		ldap.NewEntry("CN=primary,DC=example,DC=test", map[string][]string{
			"objectClass": {"group"}, "sAMAccountName": {"primary"}, "gidNumber": {"2001"},
			"objectSid": {"S-1-5-21-5-7-6-2001"}, "groupType": {"-2147483646"},
		}),
		ldap.NewEntry("CN=extra,DC=example,DC=test", map[string][]string{
			"objectClass": {"group"}, "sAMAccountName": {"extra"}, "gidNumber": {"2002"},
			"objectSid": {"S-1-5-21-5-7-6-2002"}, "groupType": {"-2147483646"}, "member": {"CN=alice,DC=example,DC=test"},
		}),
	}
	for _, entry := range entries {
		if err := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
			t.Fatal(err)
		}
	}
	d, err := domain.New(nil, domain.Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	h, err := NewDomainHandler(nil, d, &authSpy{}, "EXAMPLE", "example.test", 33, nil)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestProductionQueryRoutingPreservesQualifiersAndMemberships(t *testing.T) {
	h := productionQueryHandler(t)
	for _, name := range []string{"EXAMPLE\\alice", "alice@example.test"} {
		user, _, _, err := h.getUserByNameTimed(name)
		if err != nil || user.Username != "alice" {
			t.Fatalf("production qualified lookup: %+v %v", user, err)
		}
	}
	for _, name := range []string{"FOREIGN\\alice", "alice@foreign.test"} {
		if user, _, _, err := h.getUserByNameTimed(name); user != nil || identityquery.CodeOf(err) != identityquery.InvalidRequest {
			t.Fatalf("foreign qualifier stripped: %+v %v", user, err)
		}
	}
	request := &protocol.WinbinddRequest{Length: 2136, CommandData: make([]byte, 512)}
	copy(request.CommandData, "FOREIGN")
	copy(request.CommandData[256:], "alice")
	if resp, err := h.handleLookupName(request); resp == nil || resp.Result != protocol.WinbindResultError || identityquery.CodeOf(err) != identityquery.InvalidRequest {
		t.Fatalf("LOOKUPNAME separate domain ignored: %+v %v", resp, err)
	}
	request = &protocol.WinbinddRequest{GID: 2002}
	resp, err := h.handleGetGrGid(request)
	if err != nil || resp == nil || string(resp.ExtraData) != "alice\x00" || !bytes.Equal(resp.Data[3992:4000], make([]byte, 8)) {
		t.Fatalf("production group kept raw DNs/replay residue: %+v %v", resp, err)
	}
	gids, _, _, err := h.getUserGroupsTimed("EXAMPLE\\alice")
	if err != nil || len(gids) != 1 || gids[0] != 2002 {
		t.Fatalf("production complete membership: %v %v", gids, err)
	}
	if _, err := h.getUserGroups("missing"); identityquery.CodeOf(err) == identityquery.Found {
		t.Fatal("unknown user became empty success")
	}
}

func TestCompatibilityPointLookupWireParity(t *testing.T) {
	production := productionQueryHandler(t)
	legacy := NewHandler(nil, nil, "EXAMPLE", "example.test", 33, nil)
	legacy.SetDomainObject(production.domainObj)
	nameRequest := func(name string) protocol.WinbinddRequest {
		field := make([]byte, 256)
		copy(field, name)
		return protocol.WinbinddRequest{CommandData: field}
	}
	for _, trial := range []struct {
		name string
		call func(*Handler, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
		req  protocol.WinbinddRequest
		want uint32
	}{
		{name: "user name", call: (*Handler).handleGetPwNam, req: nameRequest("alice"), want: protocol.WinbindResultOK},
		{name: "user id", call: (*Handler).handleGetPwUID, req: protocol.WinbinddRequest{UID: 1001}, want: protocol.WinbindResultOK},
		{name: "group name", call: (*Handler).handleGetGrNam, req: nameRequest("primary"), want: protocol.WinbindResultOK},
		{name: "group id", call: (*Handler).handleGetGrGid, req: protocol.WinbinddRequest{GID: 2001}, want: protocol.WinbindResultOK},
		{name: "zero user id", call: (*Handler).handleGetPwUID, want: protocol.WinbindResultError},
		{name: "zero group id", call: (*Handler).handleGetGrGid, want: protocol.WinbindResultError},
	} {
		t.Run(trial.name, func(t *testing.T) {
			got, err := trial.call(production, &trial.req)
			old, oldErr := trial.call(legacy, &trial.req)
			if err != nil || oldErr != nil || got == nil || old == nil {
				t.Fatalf("point lookup errors: production=%v legacy=%v", err, oldErr)
			}
			if trial.name == "group id" {
				if !bytes.Equal(got.Data[3992:], make([]byte, 8)) {
					t.Fatal("production response acquired a replay-only tail")
				}
				if string(old.Data[3992:]) != getGrGidCompatDataTail {
					t.Fatal("legacy response lost its replay tail")
				}
				clear(old.Data[3992:])
			}
			if got.Result != trial.want || !reflect.DeepEqual(got, old) {
				t.Fatalf("unexpected result or payload mismatch: production=%d legacy=%d", got.Result, old.Result)
			}
		})
	}
	foreign := nameRequest(`FOREIGN\alice`)
	if got, err := production.handleGetPwNam(&foreign); got == nil || got.Result != protocol.WinbindResultError || identityquery.CodeOf(err) != identityquery.InvalidRequest {
		t.Fatalf("typed route accepted foreign qualifier: %v", err)
	}
	if got, err := legacy.handleGetPwNam(&foreign); err != nil || got == nil || got.Result != protocol.WinbindResultOK {
		t.Fatalf("legacy qualifier handling changed: %v", err)
	}
}

func TestProductionQueryFailuresCannotBecomeReplayAbsenceOrPartialSIDSuccess(t *testing.T) {
	h := productionQueryHandler(t)
	cause := errors.New("underlying storage not found")
	var err error = &identityquery.Error{Code: identityquery.Unavailable, Cause: cause}
	if isNotFoundLookupError(err) {
		t.Fatal("typed failure classified by its message")
	}
	sids, err := h.collectUserSIDList("alice", "S-1-5-21-5-7-6-1001", true)
	if sids != nil || identityquery.CodeOf(err) != identityquery.Unavailable {
		t.Fatalf("token failure became POSIX-derived partial success: %v %v", sids, err)
	}
	if err := h.domainObj.LDAPCacheState().ActiveStore().SetCBOR("ldap:obj:v2:example.test:cn=alice,dc=example,dc=test", "corrupt"); err != nil {
		t.Fatal(err)
	}
	if user, _, _, err := h.getUserByNameTimed("alice"); user != nil || !errors.Is(err, persist.ErrCorrupt) {
		t.Fatalf("corruption became absence: %+v %v", user, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if resp, err := h.HandleRequestContext(ctx, &protocol.WinbinddRequest{}); resp != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled handler returned result: %+v %v", resp, err)
	}
	//lint:ignore SA1012 Verify explicit nil-context refusal.
	if _, err := h.HandleRequestContext(nil, &protocol.WinbinddRequest{}); err == nil { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal("nil context accepted")
	}
}
