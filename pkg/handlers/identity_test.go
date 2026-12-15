package handlers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/ldap/v3"
)

func TestEnumerationPackingRejectsInvalidIdentities(t *testing.T) {
	t.Parallel()

	valid := &ldapattr.UserInfo{Username: "alice", UID: 65536, GID: 65537}
	for _, trial := range []struct {
		name      string
		user      *ldapattr.UserInfo
		attribute string
		kind      error
	}{
		{name: "nil record", attribute: "enumeration", kind: ldapattr.ErrInvalidMapping},
		{
			name: "name before numeric fields", user: &ldapattr.UserInfo{Username: " \t"},
			attribute: "sAMAccountName", kind: ldapattr.ErrInvalidMapping,
		},
		{
			name: "uid before gid", user: &ldapattr.UserInfo{Username: "root"},
			attribute: "uidNumber", kind: ldapattr.ErrInvalidMapping,
		},
		{
			name: "reserved uid", user: &ldapattr.UserInfo{Username: "invalid", UID: ^uint32(0), GID: 1},
			attribute: "uidNumber", kind: ldapattr.ErrInvalidMapping,
		},
		{
			name: "primary gid before duplicate uid", user: &ldapattr.UserInfo{Username: "other", UID: valid.UID},
			attribute: "gidNumber", kind: ldapattr.ErrInvalidMapping,
		},
		{
			name: "reserved primary gid", user: &ldapattr.UserInfo{Username: "invalid", UID: 1, GID: ^uint32(0)},
			attribute: "gidNumber", kind: ldapattr.ErrInvalidMapping,
		},
		{
			name: "duplicate uid", user: &ldapattr.UserInfo{Username: "other", UID: valid.UID, GID: 1},
			attribute: "uidNumber", kind: ldapattr.ErrAmbiguousMapping,
		},
	} {
		t.Run("user/"+trial.name, func(t *testing.T) {
			resp, err := packUserEnumeration([]*ldapattr.UserInfo{valid, trial.user})
			assertEnumerationMappingError(t, resp, err, trial.attribute, trial.kind)
		})
	}
	group := &ldapattr.GroupInfo{Name: "devs", GID: 65536}
	for _, trial := range []struct {
		name      string
		group     *ldapattr.GroupInfo
		attribute string
		kind      error
	}{
		{name: "nil record", attribute: "enumeration", kind: ldapattr.ErrInvalidMapping},
		{
			name: "name before gid", group: &ldapattr.GroupInfo{Name: " \t"},
			attribute: "sAMAccountName", kind: ldapattr.ErrInvalidMapping,
		},
		{
			name: "zero gid", group: &ldapattr.GroupInfo{Name: "root"},
			attribute: "gidNumber", kind: ldapattr.ErrInvalidMapping,
		},
		{
			name: "reserved gid", group: &ldapattr.GroupInfo{Name: "invalid", GID: ^uint32(0)},
			attribute: "gidNumber", kind: ldapattr.ErrInvalidMapping,
		},
		{
			name: "duplicate gid", group: &ldapattr.GroupInfo{Name: "other", GID: group.GID},
			attribute: "gidNumber", kind: ldapattr.ErrAmbiguousMapping,
		},
	} {
		t.Run("group/"+trial.name, func(t *testing.T) {
			resp, err := packGroupEnumeration([]*ldapattr.GroupInfo{group, trial.group})
			assertEnumerationMappingError(t, resp, err, trial.attribute, trial.kind)
		})
	}
}

func assertEnumerationMappingError(
	t *testing.T,
	resp *protocol.WinbinddResponse,
	err error,
	attribute string,
	kind error,
) {
	t.Helper()

	if resp != nil {
		t.Fatal("invalid enumeration returned a reply after accepting the first record")
	}
	mapping, ok := errors.AsType[*ldapattr.MappingError](err)
	if !ok || mapping.Attribute != attribute || !errors.Is(err, kind) {
		t.Fatalf("enumeration error = %v; want MappingError for %s: %v", err, attribute, kind)
	}
}

func TestEnumerationPackingRetainsFull32BitIDs(t *testing.T) {
	t.Parallel()

	resp, err := packUserEnumeration([]*ldapattr.UserInfo{
		{Username: "alice", UID: ldapattr.MaxPOSIXID, GID: 65536},
		{Username: "bob", UID: 1, GID: 65536},
	})
	if err != nil {
		t.Fatal(err)
	}
	if count := binary.LittleEndian.Uint32(resp.Data[:4]); count != 2 {
		t.Fatalf("users sharing a primary GID: record count = %d, want 2", count)
	}
	var passwd protocol.Winpasswd
	if readErr := binary.Read(bytes.NewReader(resp.ExtraData), binary.LittleEndian, &passwd); readErr != nil {
		t.Fatal(readErr)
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
			stores := new(persist.Owner)
			if _, err := stores.Open(t.TempDir()); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := stores.Close(); err != nil {
					t.Error(err)
				}
			})
			entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
				"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uidNumber": {raw},
				"gidNumber": {"1002"}, "objectSid": {"S-1-5-21-5-7-6-1001"},
			})
			if err := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
				t.Fatal(err)
			}
			d, err := domain.New(nil, domain.Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
			if err != nil {
				t.Fatal(err)
			}
			for _, version := range []int{31, 32, 33} {
				h := NewHandler(nil, nil, "EXAMPLE", "example.test", version, nil)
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
				request, parseErr := protocol.ParseRequest(packet)
				if parseErr != nil {
					t.Fatal(parseErr)
				}
				resp, requestErr := h.HandleRequest(request)
				if requestErr == nil || resp == nil || resp.Result != protocol.WinbindResultError {
					t.Fatalf("v%d invalid identity serialized as success: %+v %v", version, resp, requestErr)
				}
			}
			h := NewHandler(nil, nil, "EXAMPLE", "example.test", 32, nil)
			h.SetDomainObject(d)
			request := &protocol.WinbinddRequest{}
			protocol.SetString(request.Data[:], "S-1-5-21-5-7-6-1001")
			resp, err := h.handleSidToUID(request)
			if err == nil || resp.Result != protocol.WinbindResultError {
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
	stores := new(persist.Owner)
	if _, err := stores.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	entry := ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
		"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uidNumber": {"4294967294"},
		"gidNumber": {"65536"}, "objectSid": {"S-1-5-21-5-7-6-1001"},
	})
	if err := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
		t.Fatal(err)
	}
	d, err := domain.New(nil, domain.Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "example.test", KerberosKeytab: "unused", KerberosPrincipal: "unused"})
	if err != nil {
		t.Fatal(err)
	}
	h := NewHandler(nil, nil, "EXAMPLE", "example.test", 32, nil)
	h.SetDomainObject(d)
	req := &protocol.WinbinddRequest{}
	protocol.SetString(req.Data[:], "S-1-5-21-5-7-6-1001")
	resp, err := h.handleSidToUID(req)
	if err != nil || resp.Result != protocol.WinbindResultOK || binary.LittleEndian.Uint32(resp.Data[:4]) != ldapattr.MaxPOSIXID {
		t.Fatalf("32-bit UID truncated or rejected: %+v %v", resp, err)
	}
	req.UID = ldapattr.MaxPOSIXID
	resp, err = h.handleUIDToSid(req)
	if err != nil || protocol.ExtractString(resp.Data[:]) != "S-1-5-21-5-7-6-1001" {
		t.Fatalf("large UID reverse mapping failed: %+v %v", resp, err)
	}
}
