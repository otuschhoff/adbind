package handlers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/ldap/v3"
)

func TestProductionNativeCoreQueriesAcrossExistingVersions(t *testing.T) {
	h := productionQueryHandler(t)
	for _, version := range []int{31, 32, 33} {
		h.protocolVersion = version
		commands, err := protocol.NativeCommands(version)
		if err != nil {
			t.Fatal(err)
		}
		for _, command := range commands {
			for _, target := range []string{"EXAMPLE\\alice", "FOREIGN\\alice"} {
				if command.Name != "GETPWNAM" {
					continue
				}
				var frame [2136]byte
				binary.LittleEndian.PutUint32(frame[:4], uint32(len(frame)))
				binary.LittleEndian.PutUint32(frame[4:8], command.Wire)
				copy(frame[320:], target)
				request, err := protocol.ParseRequest(frame[:])
				if err != nil {
					t.Fatal(err)
				}
				response, err := h.HandleRequestContext(t.Context(), request)
				if response == nil {
					t.Fatalf("native v%d returned no response: %v", version, err)
				}
				if target == "FOREIGN\\alice" {
					if response.Result != protocol.WinbindResultError || identityquery.CodeOf(err) != identityquery.InvalidRequest {
						t.Fatalf("native v%d lost domain: %+v %v", version, response, err)
					}
					continue
				}
				var user protocol.Winpasswd
				if err != nil {
					t.Fatal(err)
				}
				if err := binary.Read(bytes.NewReader(response.Data[:]), binary.LittleEndian, &user); err != nil {
					t.Fatal(err)
				}
				if response.Result != protocol.WinbindResultOK || user.PWUID != 1001 || user.PWGID != 2001 || protocol.ExtractString(user.PWName[:]) != "alice" {
					t.Fatalf("native v%d passwd projection: %+v", version, user)
				}
			}
		}
	}
}

func TestProductionLookupNameSeparateDomainCannotBecomeClientTagFallback(t *testing.T) {
	h := productionQueryHandler(t)
	for _, selector := range []string{"FOREIGN", "wbinfo", "EXAMPLE"} {
		req := &protocol.WinbinddRequest{CommandData: make([]byte, 512)}
		copy(req.CommandData, selector)
		copy(req.CommandData[256:], "alice")
		response, err := h.handleLookupName(req)
		if response == nil {
			t.Fatalf("selector %q returned no response: %v", selector, err)
		}
		if selector == "EXAMPLE" {
			if err != nil || response.Result != protocol.WinbindResultOK || protocol.ExtractString(response.Data[:256]) != "S-1-5-21-5-7-6-1001" {
				t.Fatalf("valid separate domain rejected: %+v %v", response, err)
			}
		} else if response.Result != protocol.WinbindResultError || identityquery.CodeOf(err) != identityquery.InvalidRequest {
			t.Fatalf("separate selector ignored: %q %+v %v", selector, response, err)
		}
	}
}

func TestProductionGroupCannotDropAnUnresolvedMember(t *testing.T) {
	h := productionQueryHandler(t)
	entry := ldap.NewEntry("CN=extra,DC=example,DC=test", map[string][]string{
		"objectClass": {"group"}, "sAMAccountName": {"extra"}, "gidNumber": {"2002"}, "objectSid": {"S-1-5-21-5-7-6-2002"},
		"member": {"CN=alice,DC=example,DC=test", "CN=missing,DC=example,DC=test"},
	})
	if err := (ldapcache.Writer{State: h.domainObj.LDAPCacheState()}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	response, err := h.handleGetGrGid(&protocol.WinbinddRequest{GID: 2002})
	if response == nil || response.Result != protocol.WinbindResultError || len(response.ExtraData) != 0 || identityquery.CodeOf(err) != identityquery.Unavailable {
		t.Fatalf("unresolved member became partial success: %+v %v", response, err)
	}
}

func TestProductionSIDAdaptersPreserveCorruptionAndDoNotCopyReplayTails(t *testing.T) {
	h := productionQueryHandler(t)
	for _, test := range []struct{ sid, want string }{
		{"S-1-5-21-5-7-6-1001", "U1001\n\x00"}, {"S-1-5-21-5-7-6-2001", "G2001\n\x00"},
	} {
		response, err := h.handleSidToXIDCompat(test.sid)
		if err != nil || string(response.ExtraData) != test.want || !bytes.Equal(response.Data[3992:4000], make([]byte, 8)) {
			t.Fatalf("typed SID projection/replay isolation: %+v %v", response, err)
		}
	}
	if err := h.domainObj.LDAPCacheState().ActiveStore().SetCBOR("ldap:obj:v2:example.test:cn=alice,dc=example,dc=test", "corrupt"); err != nil {
		t.Fatal(err)
	}
	ridReq := &protocol.WinbinddRequest{CommandData: make([]byte, 256)}
	copy(ridReq.CommandData, "S-1-5-21-5-7-6")
	for _, call := range []func() (*protocol.WinbinddResponse, error){
		func() (*protocol.WinbinddResponse, error) { return h.handleSidToXIDCompat("S-1-5-21-5-7-6-1001") },
		func() (*protocol.WinbinddResponse, error) {
			return h.handleXIDsToSIDs(&protocol.WinbinddRequest{ExtraData: []byte("U1001\nG2001\n\x00")})
		},
		func() (*protocol.WinbinddResponse, error) {
			return h.handleLookupRIDsCompat(ridReq, []uint32{1001, 2001})
		},
	} {
		response, err := call()
		if response.Result != protocol.WinbindResultError || len(response.ExtraData) != 0 || !errors.Is(err, persist.ErrCorrupt) {
			t.Fatalf("SID adapter hid corruption/returned partial success: %+v %v", response, err)
		}
	}
}
