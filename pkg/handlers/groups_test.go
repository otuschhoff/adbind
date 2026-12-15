package handlers

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/ldap/v3"
)

func TestGroupPointLookupWireLayout(t *testing.T) {
	production := productionQueryHandler(t)
	legacy := NewHandler(nil, nil, "EXAMPLE", "example.test", 33, nil)
	legacy.SetDomainObject(production.domainObj)
	const wideGID = 0x81234567
	for _, entry := range []*ldap.Entry{
		ldap.NewEntry("CN=bob,DC=example,DC=test", map[string][]string{
			"objectClass": {"user"}, "sAMAccountName": {"bob"}, "uidNumber": {"1002"}, "gidNumber": {"2001"},
			"objectSid": {"S-1-5-21-5-7-6-1002"},
		}),
		ldap.NewEntry("CN=wide,DC=example,DC=test", map[string][]string{
			"objectClass": {"group"}, "sAMAccountName": {"wide"}, "gidNumber": {"2166572391"},
			"objectSid": {"S-1-5-21-5-7-6-2003"}, "groupType": {"-2147483646"},
			"member": {"CN=alice,DC=example,DC=test", "CN=bob,DC=example,DC=test"},
		}),
	} {
		if err := (ldapcache.Writer{State: production.domainObj.LDAPCacheState()}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
			t.Fatal(err)
		}
	}

	for _, trial := range []struct {
		name       string
		call       func(*Handler, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
		request    protocol.WinbinddRequest
		group      [520]byte
		members    string
		hasGIDTail bool
	}{
		{
			name:    "name with multiple members",
			call:    (*Handler).handleGetGrNam,
			request: groupNameRequest("wide"),
			group:   groupWireRecord("wide", wideGID, 2),
			members: "alice,bob\x00",
		},
		{
			name:       "gid with multiple members",
			call:       (*Handler).handleGetGrGid,
			request:    protocol.WinbinddRequest{GID: wideGID},
			group:      groupWireRecord("wide", wideGID, 2),
			members:    "alice,bob\x00",
			hasGIDTail: true,
		},
		{
			name:    "name without members",
			call:    (*Handler).handleGetGrNam,
			request: groupNameRequest("primary"),
			group:   groupWireRecord("primary", 2001, 0),
			members: "\x00",
		},
		{
			name:       "gid without members",
			call:       (*Handler).handleGetGrGid,
			request:    protocol.WinbinddRequest{GID: 2001},
			group:      groupWireRecord("primary", 2001, 0),
			members:    "\x00",
			hasGIDTail: true,
		},
	} {
		t.Run(trial.name, func(t *testing.T) {
			for _, route := range []struct {
				name     string
				handler  *Handler
				isLegacy bool
			}{
				{name: "production", handler: production},
				{name: "legacy", handler: legacy, isLegacy: true},
			} {
				t.Run(route.name, func(t *testing.T) {
					want := &protocol.WinbinddResponse{
						Result:        protocol.WinbindResultOK,
						StructVersion: 2,
						ExtraData:     []byte(trial.members),
					}
					copy(want.Data[:], trial.group[:])
					if route.isLegacy && trial.hasGIDTail {
						copy(want.Data[3992:], "\x00\xb5\xc6\xa8\x8d\x55\x00\x00")
					}

					req := trial.request
					got, err := trial.call(route.handler, &req)
					if err != nil || !reflect.DeepEqual(got, want) {
						t.Fatalf("group lookup reply differs from wire contract: %v", err)
					}
				})
			}
		})
	}
}

func TestGroupEnumerationWireLayout(t *testing.T) {
	t.Parallel()

	t.Run("empty snapshot has no extra data", func(t *testing.T) {
		want := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: 2}
		got, err := packGroupEnumeration(nil)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("empty group enumeration reply differs from wire contract: %v", err)
		}
	})

	t.Run("adjacent records with full name and numeric fields", func(t *testing.T) {
		fullName := strings.Repeat("a", 256)
		groups := []*ldapclient.GroupInfo{
			{Name: "primary", GID: 2001},
			{Name: fullName + "suffix", GID: 0x81234567, Members: make([]string, 257)},
		}
		first := groupWireRecord("primary", 2001, 0)
		second := groupWireRecord(fullName, 0x81234567, 257)
		want := &protocol.WinbinddResponse{
			Result:        protocol.WinbindResultOK,
			StructVersion: 2,
			ExtraData:     append(first[:], second[:]...),
		}
		want.Data[0] = 2

		got, err := packGroupEnumeration(groups)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("group enumeration reply differs from wire contract: %v", err)
		}
	})
}

func groupNameRequest(name string) protocol.WinbinddRequest {
	field := make([]byte, 256)
	copy(field, name)
	return protocol.WinbinddRequest{CommandData: field}
}

func groupWireRecord(name string, gid, members uint32) [520]byte {
	var record [520]byte
	copy(record[:256], name)
	record[256] = 'x'
	binary.LittleEndian.PutUint32(record[512:516], gid)
	binary.LittleEndian.PutUint32(record[516:520], members)
	return record
}
