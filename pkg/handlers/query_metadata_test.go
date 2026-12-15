package handlers

import (
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/ldap/v3"
)

func TestProductionMetadataCannotPublishStaleSummaries(t *testing.T) {
	h := productionQueryHandler(t)
	entry := ldap.NewEntry("DC=example,DC=test", map[string][]string{
		"objectClass": {"domainDNS"}, "netBIOSName": {"EXAMPLE"}, "objectSid": {"S-1-5-21-5-7-6"},
	})
	if err := (ldapcache.Writer{State: h.domainObj.LDAPCacheState()}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	for _, call := range []func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error){h.handleDomainName, h.handleDomainInfo} {
		if response, err := call(&protocol.WinbinddRequest{}); err != nil || response.Result != protocol.WinbindResultOK {
			t.Fatalf("warm metadata: result=%d err=%v", response.Result, err)
		}
	}
	if err := h.domainObj.LDAPCacheState().ActiveStore().SetCBOR("ldap:obj:v2:example.test:cn=broken,dc=example,dc=test", "corrupt"); err != nil {
		t.Fatal(err)
	}
	for _, call := range []func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error){h.handleDomainName, h.handleDomainInfo} {
		if response, err := call(&protocol.WinbinddRequest{}); response.Result != protocol.WinbindResultError || !errors.Is(err, persist.ErrCorrupt) {
			t.Fatalf("metadata fallback hid corruption: result=%d err=%v", response.Result, err)
		}
	}
	request := &protocol.WinbinddRequest{CommandData: make([]byte, 256)}
	copy(request.CommandData, "FOREIGN")
	if _, err := h.handleDomainInfo(request); identityquery.CodeOf(err) != identityquery.InvalidRequest {
		t.Fatalf("unknown metadata domain fell through: %v", err)
	}
}

func TestProductionInventoriesKeepNamesAndPOSIXRecordsSeparate(t *testing.T) {
	h := productionQueryHandler(t)
	for range 2 {
		names, _, ldapDuration, err := h.listUsersTimed()
		if err != nil || len(names) != 1 || names[0].Username != "alice" || names[0].UID != 0 || ldapDuration != 0 {
			t.Fatalf("name inventory/timing: %v LDAP=%s err=%v", names, ldapDuration, err)
		}
		users, err := h.enumerateUsers()
		if err != nil || len(users) != 1 || users[0].UID != 1001 || users[0].GID != 2001 {
			t.Fatalf("passwd inventory: %v %v", users, err)
		}
		groups, err := h.enumerateGroups()
		if err != nil || len(groups) != 2 {
			t.Fatalf("group inventory: %v %v", groups, err)
		}
		for _, group := range groups {
			if group.Name == "extra" && (len(group.Members) != 1 || group.Members[0] != "alice") {
				t.Fatalf("unresolved inventory group: %+v", group)
			}
		}
	}
	h.listUsersCacheSet([]byte("stale"), 1)
	h.listGroupsCacheSet([]byte("stale"), 1)
	if len(h.userListCache.payload) != 0 || len(h.groupListCache.payload) != 0 {
		t.Fatal("production stored an unfenced replay payload")
	}
}

func TestProductionXIDBatchesRejectMalformedAndAmbiguousInputs(t *testing.T) {
	h := productionQueryHandler(t)
	for _, payload := range []string{"U1001\nbad\n\x00", "U0\n\x00", "U4294967295\n\x00"} {
		if response, err := h.handleXIDsToSIDs(&protocol.WinbinddRequest{ExtraData: []byte(payload)}); response.Result != protocol.WinbindResultError || len(response.ExtraData) != 0 || identityquery.CodeOf(err) != identityquery.InvalidRequest {
			t.Fatalf("invalid XID batch accepted: result=%d bytes=%d err=%v", response.Result, len(response.ExtraData), err)
		}
	}
	entry := ldap.NewEntry("CN=primary,DC=example,DC=test", map[string][]string{
		"objectClass": {"group"}, "sAMAccountName": {"primary"}, "gidNumber": {"1001"}, "objectSid": {"S-1-5-21-5-7-6-2001"},
	})
	if err := (ldapcache.Writer{State: h.domainObj.LDAPCacheState()}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	if response, err := h.handleXIDsToSIDs(&protocol.WinbinddRequest{ExtraData: []byte("B1001\n\x00")}); response.Result != protocol.WinbindResultError || len(response.ExtraData) != 0 || identityquery.CodeOf(err) != identityquery.Ambiguous {
		t.Fatalf("unknown-kind ID chose a namespace or changed batch cardinality: result=%d err=%v", response.Result, err)
	}
}
