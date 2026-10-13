package handlers

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestEnumerationPackingRejectsInvalidIdentities(t *testing.T) {
	valid := &ldapattr.UserInfo{Username: "alice", UID: 65536, GID: 65537}
	for _, users := range [][]*ldapattr.UserInfo{
		{{UID: 1, GID: 1}},
		{nil}, {{Username: "root", UID: 0, GID: 1}},
		{{Username: "invalid", UID: ^uint32(0), GID: 1}},
		{{Username: "invalid", UID: 1, GID: 0}},
		{{Username: "invalid", UID: 1, GID: ^uint32(0)}}, {valid, valid},
	} {
		if resp, err := packUserEnumeration(users); err == nil || resp != nil {
			t.Fatalf("invalid user enumeration serialized success: %+v %v", resp, err)
		}
	}
	group := &ldapattr.GroupInfo{Name: "devs", GID: 65536}
	for _, groups := range [][]*ldapattr.GroupInfo{
		{{GID: 1}},
		{nil}, {{Name: "root", GID: 0}}, {{Name: "invalid", GID: ^uint32(0)}}, {group, group},
	} {
		if resp, err := packGroupEnumeration(groups); err == nil || resp != nil {
			t.Fatalf("invalid group enumeration serialized success: %+v %v", resp, err)
		}
	}
}

func TestEnumerationPackingRetainsFull32BitIDs(t *testing.T) {
	resp, err := packUserEnumeration([]*ldapattr.UserInfo{{Username: "alice", UID: ldapattr.MaxPOSIXID, GID: 65536}})
	if err != nil {
		t.Fatal(err)
	}
	var passwd protocol.Winpasswd
	if err := binary.Read(bytes.NewReader(resp.ExtraData), binary.LittleEndian, &passwd); err != nil {
		t.Fatal(err)
	}
	if passwd.PWUID != ldapattr.MaxPOSIXID || passwd.PWGID != 65536 {
		t.Fatalf("enumerated IDs truncated: %+v", passwd)
	}
	resp, err = packGroupEnumeration([]*ldapattr.GroupInfo{{Name: "devs", GID: ldapattr.MaxPOSIXID}})
	if err != nil {
		t.Fatal(err)
	}
	var group protocol.Wingroup
	if err := binary.Read(bytes.NewReader(resp.ExtraData), binary.LittleEndian, &group); err != nil {
		t.Fatal(err)
	}
	if group.GRGID != ldapattr.MaxPOSIXID {
		t.Fatalf("enumerated GID truncated: %+v", group)
	}
}

func TestInvalidIdentityCannotBecomeWireSuccess(t *testing.T) {
	for _, raw := range []string{"", "broken", "1001tail", "0", "4294967295"} {
		t.Run(raw, func(t *testing.T) {
			persist.CloseGlobal()
			if _, err := persist.InitializeGlobal(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { persist.CloseGlobal() })
			entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
				"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uidNumber": {raw},
				"gidNumber": {"1002"}, "objectSid": {"S-1-5-21-5-7-6-1001"},
			})
			if err := ldapcache.SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
				t.Fatal(err)
			}
			d, err := domain.New(domain.Config{DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			for _, version := range []int{31, 32, 33} {
				h := NewHandler(nil, "EXAMPLE", "example.test", version, nil)
				h.SetDomainObject(d)
				size := uint32(2136)
				if version == 31 {
					size = 2128
				}
				packet := make([]byte, size)
				binary.LittleEndian.PutUint32(packet, size)
				commands, _ := protocol.NativeCommands(version)
				for _, cmd := range commands {
					if cmd.Name == "GETPWNAM" {
						binary.LittleEndian.PutUint32(packet[4:], cmd.Wire)
					}
				}
				offset, _, _ := protocol.NativeRequestLayout(size)
				copy(packet[offset:], "alice")
				request, err := protocol.ParseRequest(packet)
				if err != nil {
					t.Fatal(err)
				}
				resp, err := h.HandleRequest(request)
				if err == nil || resp == nil || resp.Result != protocol.WINBINDD_ERROR {
					t.Fatalf("v%d invalid identity serialized as success: %+v %v", version, resp, err)
				}
			}
			h := NewHandler(nil, "EXAMPLE", "example.test", 32, nil)
			h.SetDomainObject(d)
			request := &protocol.WinbinddRequest{}
			protocol.SetString(request.Data[:], "S-1-5-21-5-7-6-1001")
			resp, err := h.handleSidToUid(request)
			if err == nil || resp.Result != protocol.WINBINDD_ERROR {
				t.Fatalf("invalid SID->UID serialized as success: %+v %v", resp, err)
			}
			compat, err := h.handleSidToXIDCompat("S-1-5-21-5-7-6-1001")
			if err != nil || string(compat.ExtraData) != "\n\x00" {
				t.Fatalf("compat not-found shape changed or fabricated ID: %+v %v", compat, err)
			}
		})
	}
}

func TestWireConversionRetainsFull32BitID(t *testing.T) {
	persist.CloseGlobal()
	if _, err := persist.InitializeGlobal(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persist.CloseGlobal() })
	entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
		"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uidNumber": {"4294967294"},
		"gidNumber": {"65536"}, "objectSid": {"S-1-5-21-5-7-6-1001"},
	})
	if err := ldapcache.SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	d, err := domain.New(domain.Config{DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(nil, "EXAMPLE", "example.test", 32, nil)
	h.SetDomainObject(d)
	req := &protocol.WinbinddRequest{}
	protocol.SetString(req.Data[:], "S-1-5-21-5-7-6-1001")
	resp, err := h.handleSidToUid(req)
	if err != nil || resp.Result != protocol.WINBINDD_OK || binary.LittleEndian.Uint32(resp.Data[:4]) != ldapattr.MaxPOSIXID {
		t.Fatalf("32-bit UID truncated or rejected: %+v %v", resp, err)
	}
	req.UID = ldapattr.MaxPOSIXID
	resp, err = h.handleUidToSid(req)
	if err != nil || protocol.ExtractString(resp.Data[:]) != "S-1-5-21-5-7-6-1001" {
		t.Fatalf("large UID reverse mapping failed: %+v %v", resp, err)
	}
}
