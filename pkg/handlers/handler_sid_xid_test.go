package handlers

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestSidToUIDSIDFromRequestCmd25CompatSideband(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdPing}
	req.ExtraData = []byte("S-1-5-21-749-139-949-7507\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	sid, compat := sidToUIDSIDFromRequest(req)
	if sid != "S-1-5-21-749-139-949-7507" {
		t.Fatalf("sidToUIDSIDFromRequest sid = %q, want %q", sid, "S-1-5-21-749-139-949-7507")
	}
	if !compat {
		t.Fatal("sidToUIDSIDFromRequest compat = false, want true")
	}
}

func TestSidToUIDSIDFromRequestCmd14UsesDataField(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdSIDToUID}
	protocol.SetString(req.Data[:], "S-1-5-21-749-139-949-7507")

	sid, compat := sidToUIDSIDFromRequest(req)
	if sid != "S-1-5-21-749-139-949-7507" {
		t.Fatalf("sidToUIDSIDFromRequest sid = %q, want %q", sid, "S-1-5-21-749-139-949-7507")
	}
	if compat {
		t.Fatal("sidToUIDSIDFromRequest compat = true, want false")
	}
}

func TestHandleSidToUidCmd25CompatIncludesSambaTail(t *testing.T) {
	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdPing}
	req.ExtraData = []byte("S-1-5-21-749-139-949-7507\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	var resp protocol.WinbinddResponse
	copy(resp.Data[3992:4000], sidToUIDCompatDataTail)

	if got := string(resp.Data[3992:4000]); got != sidToUIDCompatDataTail {
		t.Fatalf("cmd25 compat data tail = %v, want %v", got, sidToUIDCompatDataTail)
	}
	if sid, compat := sidToUIDSIDFromRequest(req); sid == "" || !compat {
		t.Fatalf("sidToUIDSIDFromRequest() = (%q,%v), want non-empty sid and compat=true", sid, compat)
	}
}

func TestHandleRequestCmd25CompatSID2XIDUserResponse(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdPing}
	req.ExtraData = []byte(user.SID + "\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd25 SID2XID user) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd25 SID2XID user result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := string(resp.ExtraData); got != "U1001\n\x00" {
		t.Fatalf("cmd25 SID2XID user extra_data = %q, want %q", got, "U1001\\n\\x00")
	}
	if got := string(resp.Data[3992:4000]); got != sidToUIDCompatDataTail {
		t.Fatalf("cmd25 SID2XID user data tail = %v, want %v", got, sidToUIDCompatDataTail)
	}
}

func TestHandleRequestCmd25CompatSID2XIDGroupResponse(t *testing.T) {
	group := &ldap.GroupInfo{
		Name:    "devops",
		SID:     "S-1-5-21-749-139-949-8888",
		GID:     7001,
		DN:      "CN=devops,CN=Users,DC=testdomain,DC=local",
		Members: []string{"user01"},
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, group))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdPing}
	req.ExtraData = []byte(group.SID + "\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd25 SID2XID group) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd25 SID2XID group result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := string(resp.ExtraData); got != "G7001\n\x00" {
		t.Fatalf("cmd25 SID2XID group extra_data = %q, want %q", got, "G7001\\n\\x00")
	}
	if got := string(resp.Data[3992:4000]); got != sidToUIDCompatDataTail {
		t.Fatalf("cmd25 SID2XID group data tail = %v, want %v", got, sidToUIDCompatDataTail)
	}
}

func TestGetSidToUIDCompatNotFoundResponseUsesSambaShape(t *testing.T) {
	resp := getSidToUIDCompatNotFoundResponse()
	if resp == nil {
		t.Fatal("getSidToUIDCompatNotFoundResponse() returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd25 not-found response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd25 not-found structVersion = %d, want 2", resp.StructVersion)
	}
	if got := string(resp.Data[3992:4000]); got != sidToUIDCompatNotFoundDataTail {
		t.Fatalf("cmd25 not-found data tail = %v, want %v", got, sidToUIDCompatNotFoundDataTail)
	}
	if got := string(resp.ExtraData); got != "\n\x00" {
		t.Fatalf("cmd25 not-found extra_data = %q, want %q", got, "\\n\\x00")
	}
}

func TestHandleRequestCmd25CompatSID2XIDNotFoundMatchesSambaShape(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdPing}
	req.ExtraData = []byte("S-1-5-21-647557796-3002075530-702996772-12749\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd25 SID2XID not found) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd25 SID2XID not found) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd25 SID2XID not-found result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd25 SID2XID not-found structVersion = %d, want 2", resp.StructVersion)
	}
	if got := string(resp.Data[3992:4000]); got != sidToUIDCompatNotFoundDataTail {
		t.Fatalf("cmd25 SID2XID not-found data tail = %v, want %v", got, sidToUIDCompatNotFoundDataTail)
	}
	if got := string(resp.ExtraData); got != "\n\x00" {
		t.Fatalf("cmd25 SID2XID not-found extra_data = %q, want %q", got, "\\n\\x00")
	}
}

func TestHandleRequestGetUserSIDsIncludesCountHeader(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserSIDs}
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("user01\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETUSERSIDS) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("GETUSERSIDS result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("GETUSERSIDS structVersion = %d, want 2", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 1 {
		t.Fatalf("GETUSERSIDS count header = %d, want %d", got, 1)
	}
	if got := string(resp.ExtraData); got != user.SID {
		t.Fatalf("GETUSERSIDS extra_data = %q, want %q", got, user.SID)
	}
}

func TestHandleRequestCmd44CompatGetUserSIDsBySID(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: 44}
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte(user.SID+"\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd44 GETUSERSIDS compat) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd44 GETUSERSIDS compat result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd44 GETUSERSIDS compat structVersion = %d, want 2", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 1 {
		t.Fatalf("cmd44 GETUSERSIDS compat count header = %d, want %d", got, 1)
	}
	if got := string(resp.ExtraData); got != user.SID {
		t.Fatalf("cmd44 GETUSERSIDS compat extra_data = %q, want %q", got, user.SID)
	}
	if got := string(resp.Data[3992:4000]); got != getUserSIDsCompatDataTail {
		t.Fatalf("cmd44 GETUSERSIDS compat data tail = %v, want %v", got, getUserSIDsCompatDataTail)
	}
}

func TestHandleRequestCmd45CompatGetUserDomGroupsBySID(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: 45}
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte(user.SID+"\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd45 GETUSERDOMGROUPS compat) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd45 GETUSERDOMGROUPS compat result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd45 GETUSERDOMGROUPS compat structVersion = %d, want 2", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 1 {
		t.Fatalf("cmd45 GETUSERDOMGROUPS compat count header = %d, want %d", got, 1)
	}
	if got := string(resp.ExtraData); got != user.SID {
		t.Fatalf("cmd45 GETUSERDOMGROUPS compat extra_data = %q, want %q", got, user.SID)
	}
	if got := string(resp.Data[3992:4000]); got != getUserDomGroupsCompatDataTail {
		t.Fatalf("cmd45 GETUSERDOMGROUPS compat data tail = %v, want %v", got, getUserDomGroupsCompatDataTail)
	}
}

func TestHandleRequestCmd46CompatGetSidAliasesBySID(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	client := newMockLDAPClient(user, nil)

	const (
		alias1SID = "S-1-5-21-749-139-949-26265"
		alias2SID = "S-1-5-21-749-139-949-23161"
		alias3SID = "S-1-5-21-749-139-949-12774"
		alias4SID = "S-1-5-21-749-139-949-23170"
	)
	client.GroupSearcher.SetGroup("Alias1", &ldap.GroupInfo{Name: "Alias1", SID: alias1SID, GID: 26265, DN: "CN=Alias1,CN=Users,DC=testdomain,DC=local", Members: []string{user.Username}})
	client.GroupSearcher.SetGroup("Alias2", &ldap.GroupInfo{Name: "Alias2", SID: alias2SID, GID: 23161, DN: "CN=Alias2,CN=Users,DC=testdomain,DC=local", Members: []string{user.Username}})
	client.GroupSearcher.SetGroup("Alias3", &ldap.GroupInfo{Name: "Alias3", SID: alias3SID, GID: 12774, DN: "CN=Alias3,CN=Users,DC=testdomain,DC=local", Members: []string{user.Username}})
	client.GroupSearcher.SetGroup("Alias4", &ldap.GroupInfo{Name: "Alias4", SID: alias4SID, GID: 23170, DN: "CN=Alias4,CN=Users,DC=testdomain,DC=local", Members: []string{user.Username}})

	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", client)
	handler.domainObj.UpsertObjectRecord(user.DN, map[string][]string{
		"objectClass":       {"top", "person", "user"},
		"sAMAccountName":    {user.Username},
		"objectSid":         {user.SID},
		"uidNumber":         {"1001"},
		"gidNumber":         {"1001"},
		"displayName":       {user.Gecos},
		"cn":                {user.Gecos},
		"unixHomeDirectory": {user.HomeDirectory},
		"loginShell":        {user.Shell},
		"memberOf": {
			"CN=Alias1,CN=Users,DC=testdomain,DC=local",
			"CN=Alias2,CN=Users,DC=testdomain,DC=local",
			"CN=Alias3,CN=Users,DC=testdomain,DC=local",
			"CN=Alias4,CN=Users,DC=testdomain,DC=local",
		},
	})
	handler.domainObj.UpsertObjectRecord("CN=Alias1,CN=Users,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"Alias1"},
		"objectSid":      {alias1SID},
		"gidNumber":      {"26265"},
		"groupType":      {"-2147483646"},
	})
	handler.domainObj.UpsertObjectRecord("CN=Alias2,CN=Users,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"Alias2"},
		"objectSid":      {alias2SID},
		"gidNumber":      {"23161"},
		"groupType":      {"-2147483646"},
	})
	handler.domainObj.UpsertObjectRecord("CN=Alias3,CN=Users,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"Alias3"},
		"objectSid":      {alias3SID},
		"gidNumber":      {"12774"},
		"groupType":      {"-2147483646"},
	})
	handler.domainObj.UpsertObjectRecord("CN=Alias4,CN=Users,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"Alias4"},
		"objectSid":      {alias4SID},
		"gidNumber":      {"23170"},
		"groupType":      {"-2147483646"},
	})

	req := &protocol.WinbinddRequest{Cmd: compatWinbinddGetSidAliases}
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-749-139-949\x00"))
	req.ExtraData = []byte(user.SID + "\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd46 GETSIDALIASES compat) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd46 GETSIDALIASES compat result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd46 GETSIDALIASES compat structVersion = %d, want 2", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 4 {
		t.Fatalf("cmd46 GETSIDALIASES compat count header = %d, want %d", got, 4)
	}
	gotAliases := strings.Split(string(resp.ExtraData), "\n")
	if len(gotAliases) != 4 {
		t.Fatalf("cmd46 GETSIDALIASES compat alias count = %d, want %d", len(gotAliases), 4)
	}
	wantAliases := map[string]struct{}{
		alias1SID: {},
		alias2SID: {},
		alias3SID: {},
		alias4SID: {},
	}
	for _, aliasSID := range gotAliases {
		if _, ok := wantAliases[aliasSID]; !ok {
			t.Fatalf("cmd46 GETSIDALIASES compat unexpected alias SID %q in %q", aliasSID, string(resp.ExtraData))
		}
		delete(wantAliases, aliasSID)
	}
	if len(wantAliases) != 0 {
		t.Fatalf("cmd46 GETSIDALIASES compat missing aliases: %v", wantAliases)
	}
	if strings.Contains(string(resp.ExtraData), user.SID) {
		t.Fatalf("cmd46 GETSIDALIASES compat extra_data unexpectedly contains source SID %q", user.SID)
	}
	if got := string(resp.Data[3992:4000]); got != getSidAliasesCompatDataTail {
		t.Fatalf("cmd46 GETSIDALIASES compat data tail = %v, want %v", got, getSidAliasesCompatDataTail)
	}
}

func TestHandleRequestCmd47CompatGetSidAliasesBySID(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	client := newMockLDAPClient(user, nil)

	const (
		alias1SID = "S-1-5-21-749-139-949-26265"
		alias2SID = "S-1-5-21-749-139-949-23161"
		alias3SID = "S-1-5-21-749-139-949-12774"
		alias4SID = "S-1-5-21-749-139-949-23170"
	)
	client.GroupSearcher.SetGroup("Alias1", &ldap.GroupInfo{Name: "Alias1", SID: alias1SID, GID: 26265, DN: "CN=Alias1,CN=Users,DC=testdomain,DC=local", Members: []string{user.Username}})
	client.GroupSearcher.SetGroup("Alias2", &ldap.GroupInfo{Name: "Alias2", SID: alias2SID, GID: 23161, DN: "CN=Alias2,CN=Users,DC=testdomain,DC=local", Members: []string{user.Username}})
	client.GroupSearcher.SetGroup("Alias3", &ldap.GroupInfo{Name: "Alias3", SID: alias3SID, GID: 12774, DN: "CN=Alias3,CN=Users,DC=testdomain,DC=local", Members: []string{user.Username}})
	client.GroupSearcher.SetGroup("Alias4", &ldap.GroupInfo{Name: "Alias4", SID: alias4SID, GID: 23170, DN: "CN=Alias4,CN=Users,DC=testdomain,DC=local", Members: []string{user.Username}})

	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", client)
	handler.domainObj.UpsertObjectRecord(user.DN, map[string][]string{
		"objectClass":       {"top", "person", "user"},
		"sAMAccountName":    {user.Username},
		"objectSid":         {user.SID},
		"uidNumber":         {"1001"},
		"gidNumber":         {"1001"},
		"displayName":       {user.Gecos},
		"cn":                {user.Gecos},
		"unixHomeDirectory": {user.HomeDirectory},
		"loginShell":        {user.Shell},
		"memberOf": {
			"CN=Alias1,CN=Users,DC=testdomain,DC=local",
			"CN=Alias2,CN=Users,DC=testdomain,DC=local",
			"CN=Alias3,CN=Users,DC=testdomain,DC=local",
			"CN=Alias4,CN=Users,DC=testdomain,DC=local",
		},
	})
	handler.domainObj.UpsertObjectRecord("CN=Alias1,CN=Users,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"Alias1"},
		"objectSid":      {alias1SID},
		"gidNumber":      {"26265"},
		"groupType":      {"-2147483646"},
	})
	handler.domainObj.UpsertObjectRecord("CN=Alias2,CN=Users,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"Alias2"},
		"objectSid":      {alias2SID},
		"gidNumber":      {"23161"},
		"groupType":      {"-2147483646"},
	})
	handler.domainObj.UpsertObjectRecord("CN=Alias3,CN=Users,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"Alias3"},
		"objectSid":      {alias3SID},
		"gidNumber":      {"12774"},
		"groupType":      {"-2147483646"},
	})
	handler.domainObj.UpsertObjectRecord("CN=Alias4,CN=Users,DC=testdomain,DC=local", map[string][]string{
		"objectClass":    {"top", "group"},
		"sAMAccountName": {"Alias4"},
		"objectSid":      {alias4SID},
		"gidNumber":      {"23170"},
		"groupType":      {"-2147483646"},
	})

	req := &protocol.WinbinddRequest{Cmd: 47}
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-749-139-949\x00"))
	req.ExtraData = []byte(user.SID + "\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd47 GETSIDALIASES compat) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd47 GETSIDALIASES compat result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd47 GETSIDALIASES compat structVersion = %d, want 2", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 4 {
		t.Fatalf("cmd47 GETSIDALIASES compat count header = %d, want %d", got, 4)
	}
	gotAliases := strings.Split(string(resp.ExtraData), "\n")
	if len(gotAliases) != 4 {
		t.Fatalf("cmd47 GETSIDALIASES compat alias count = %d, want %d", len(gotAliases), 4)
	}
	wantAliases := map[string]struct{}{
		alias1SID: {},
		alias2SID: {},
		alias3SID: {},
		alias4SID: {},
	}
	for _, aliasSID := range gotAliases {
		if _, ok := wantAliases[aliasSID]; !ok {
			t.Fatalf("cmd47 GETSIDALIASES compat unexpected alias SID %q in %q", aliasSID, string(resp.ExtraData))
		}
		delete(wantAliases, aliasSID)
	}
	if len(wantAliases) != 0 {
		t.Fatalf("cmd47 GETSIDALIASES compat missing aliases: %v", wantAliases)
	}
	if strings.Contains(string(resp.ExtraData), user.SID) {
		t.Fatalf("cmd47 GETSIDALIASES compat extra_data unexpectedly contains source SID %q", user.SID)
	}
	if got := string(resp.Data[3992:4000]); got != getSidAliasesCompatV2DataTail {
		t.Fatalf("cmd47 GETSIDALIASES compat data tail = %v, want %v", got, getSidAliasesCompatV2DataTail)
	}
}

func TestHandleRequestCmd47CompatGetSidAliasesNotFoundUsesSambaShape(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))
	req := &protocol.WinbinddRequest{Cmd: 47}
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("S-1-5-21-749-139-949-99999\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd47 GETSIDALIASES not-found) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd47 GETSIDALIASES not-found result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd47 GETSIDALIASES not-found structVersion = %d, want 2", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 0 {
		t.Fatalf("cmd47 GETSIDALIASES not-found count header = %d, want 0", got)
	}
	if got := len(resp.ExtraData); got != 1 || resp.ExtraData[0] != 0 {
		t.Fatalf("cmd47 GETSIDALIASES not-found extra_data = %v, want [0]", resp.ExtraData)
	}
	if got := string(resp.Data[3992:4000]); got != getSidAliasesCompatV2DataTail {
		t.Fatalf("cmd47 GETSIDALIASES not-found data tail = %v, want %v", got, getSidAliasesCompatV2DataTail)
	}
}

func TestHandleRequestCmd46CompatGetSidAliasesNotFoundUsesSambaShape(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))
	req := &protocol.WinbinddRequest{Cmd: compatWinbinddGetSidAliases}
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte("-647557796-3002075530-702996772-12749\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd46 GETSIDALIASES not-found) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("cmd46 GETSIDALIASES not-found result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
	if resp.StructVersion != 0 {
		t.Fatalf("cmd46 GETSIDALIASES not-found structVersion = %d, want 0", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 0 {
		t.Fatalf("cmd46 GETSIDALIASES not-found count header = %d, want 0", got)
	}
	if len(resp.ExtraData) != 0 {
		t.Fatalf("cmd46 GETSIDALIASES not-found extra_data len = %d, want 0", len(resp.ExtraData))
	}
	if got := append([]byte(nil), resp.Data[3992:4000]...); !bytes.Equal(got, make([]byte, 8)) {
		t.Fatalf("cmd46 GETSIDALIASES not-found data tail = %v, want all zero", got)
	}
}

func TestHandleRequestGetPwSidUsesWinpasswdLayout(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           10001,
		GID:           5000,
		DN:            "CN=User01,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/fme/users/user01",
		Shell:         "/bin/bash",
		Gecos:         "Example User One (Consultant)",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))
	expected, err := handler.getUserBySID(user.SID)
	if err != nil {
		t.Fatalf("getUserBySID() returned error: %v", err)
	}

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserBySID}
	copy(req.Data[:], []byte(user.SID+"\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWSID) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("GETPWSID response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("GETPWSID structVersion = %d, want 2", resp.StructVersion)
	}

	var passwd protocol.Winpasswd
	if err := binary.Read(bytes.NewReader(resp.Data[:binary.Size(passwd)]), binary.LittleEndian, &passwd); err != nil {
		t.Fatalf("failed to decode Winpasswd: %v", err)
	}
	if got := protocol.ExtractString(passwd.PWName[:]); got != expected.Username {
		t.Fatalf("PWName = %q, want %q", got, expected.Username)
	}
	if got := protocol.ExtractString(passwd.PWPasswd[:]); got != "*" {
		t.Fatalf("PWPasswd = %q, want %q", got, "*")
	}
	if passwd.PWUID != expected.UID {
		t.Fatalf("PWUID = %d, want %d", passwd.PWUID, expected.UID)
	}
	if passwd.PWGID != expected.GID {
		t.Fatalf("PWGID = %d, want %d", passwd.PWGID, expected.GID)
	}
	if got := protocol.ExtractString(passwd.PWGecos[:]); got != expected.Gecos {
		t.Fatalf("PWGecos = %q, want %q", got, expected.Gecos)
	}
	if got := protocol.ExtractString(passwd.PWDir[:]); got != expected.HomeDirectory {
		t.Fatalf("PWDir = %q, want %q", got, expected.HomeDirectory)
	}
	if got := protocol.ExtractString(passwd.PWShell[:]); got != expected.Shell {
		t.Fatalf("PWShell = %q, want %q", got, expected.Shell)
	}
}

func TestHandleRequestGetPwSidIgnoresNSSWinbindCallerTag(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserBySID}
	copy(req.Agent[:], []byte("nss_winbind\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWSID caller-tag only) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETPWSID caller-tag only) returned nil response")
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETPWSID caller-tag only structVersion = %d, want 0", resp.StructVersion)
	}
}

func TestHandleRequestCmd3CompatGetPwSidReadsSIDFromUser40(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           10001,
		GID:           5000,
		DN:            "CN=User01,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/fme/users/user01",
		Shell:         "/bin/bash",
		Gecos:         "Example User One (Consultant)",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))
	expected, err := handler.getUserBySID(user.SID)
	if err != nil {
		t.Fatalf("getUserBySID() returned error: %v", err)
	}

	req := &protocol.WinbinddRequest{Cmd: 3}
	copy(req.Agent[:], []byte("wbinfo\x00"))
	copy(req.Agent[40:], []byte(user.SID+"\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd3 GETPWSID compat) returned error: %v", err)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd3 GETPWSID compat response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd3 GETPWSID compat structVersion = %d, want 2", resp.StructVersion)
	}

	var passwd protocol.Winpasswd
	if err := binary.Read(bytes.NewReader(resp.Data[:binary.Size(passwd)]), binary.LittleEndian, &passwd); err != nil {
		t.Fatalf("failed to decode Winpasswd: %v", err)
	}
	if got := protocol.ExtractString(passwd.PWName[:]); got != expected.Username {
		t.Fatalf("PWName = %q, want %q", got, expected.Username)
	}
	if got := protocol.ExtractString(passwd.PWPasswd[:]); got != "*" {
		t.Fatalf("PWPasswd = %q, want %q", got, "*")
	}
	if passwd.PWUID != expected.UID {
		t.Fatalf("PWUID = %d, want %d", passwd.PWUID, expected.UID)
	}
	if passwd.PWGID != expected.GID {
		t.Fatalf("PWGID = %d, want %d", passwd.PWGID, expected.GID)
	}
}

func TestParseXIDTokens(t *testing.T) {
	tokens := parseXIDTokens([]byte("U1001\nG7001\nb42\n\x00"))
	if len(tokens) != 3 {
		t.Fatalf("parseXIDTokens length = %d, want 3", len(tokens))
	}
	if tokens[0].kind != 'U' || tokens[0].id != 1001 {
		t.Fatalf("token[0] = (%c,%d), want (U,1001)", tokens[0].kind, tokens[0].id)
	}
	if tokens[1].kind != 'G' || tokens[1].id != 7001 {
		t.Fatalf("token[1] = (%c,%d), want (G,7001)", tokens[1].kind, tokens[1].id)
	}
	if tokens[2].kind != 'B' || tokens[2].id != 42 {
		t.Fatalf("token[2] = (%c,%d), want (B,42)", tokens[2].kind, tokens[2].id)
	}
}

func TestParseXIDTokenRejectsInvalid(t *testing.T) {
	if _, ok := parseXIDToken("X7001"); ok {
		t.Fatal("parseXIDToken accepted invalid prefix")
	}
	if _, ok := parseXIDToken("G7O01"); ok {
		t.Fatal("parseXIDToken accepted non-digit payload")
	}
	if _, ok := parseXIDToken("G"); ok {
		t.Fatal("parseXIDToken accepted too-short token")
	}
}

func TestHandleRequestXIDsToSIDsInvalidPayload(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdUnixIDsToSIDs}
	req.ExtraData = []byte("not-a-token\n")

	resp, err := handler.HandleRequest(req)
	if err == nil {
		t.Fatal("HandleRequest(XIDS_TO_SIDS invalid) expected error")
	}
	if resp == nil {
		t.Fatal("HandleRequest(XIDS_TO_SIDS invalid) returned nil response")
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("XIDS_TO_SIDS invalid response result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

func TestHandleXIDsToSIDsFormatsExtraDataTerminator(t *testing.T) {
	got := formatXIDsToSIDsExtraData([]string{"S-1-5-21-5-7-6-7001"})
	if len(got) < 2 || got[len(got)-2] != '\n' || got[len(got)-1] != 0 {
		t.Fatalf("formatted cmd26 payload missing newline+NUL terminator: %v", got)
	}
	if string(got) != "S-1-5-21-5-7-6-7001\n\x00" {
		t.Fatalf("formatted cmd26 payload = %q", string(got))
	}
}

func TestHandleRequestXIDsToSIDsNotFoundReturnsDashPlaceholder(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdUnixIDsToSIDs}
	req.ExtraData = []byte("G12345\n")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(XIDS_TO_SIDS missing gid) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(XIDS_TO_SIDS missing gid) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("XIDS_TO_SIDS missing gid response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := string(resp.ExtraData); got != "-\n\x00" {
		t.Fatalf("XIDS_TO_SIDS missing gid extra_data = %q, want %q", got, "-\\n\\x00")
	}
}

func TestIsNotFoundLookupError(t *testing.T) {
	if !isNotFoundLookupError(protocolError("user not found with SID: S-1-5-21-5-7-6-7507")) {
		t.Fatalf("isNotFoundLookupError(user not found with SID) = false, want true")
	}
	if !isNotFoundLookupError(protocolError("group not found: gid=12345")) {
		t.Fatalf("isNotFoundLookupError(group not found) = false, want true")
	}
	if !isNotFoundLookupError(protocolError("LDAP Result Code 32 \"No Such Object\": not found")) {
		t.Fatalf("isNotFoundLookupError(ldap no such object) = false, want true")
	}
	if !isNotFoundLookupError(protocolError("ldap error 32: object missing")) {
		t.Fatalf("isNotFoundLookupError(ldap error 32) = false, want true")
	}
	if isNotFoundLookupError(protocolError("no LDAP DC connection available")) {
		t.Fatalf("isNotFoundLookupError(no LDAP DC) = true, want false")
	}
}

type protocolError string

func (e protocolError) Error() string { return string(e) }

func TestHandleRequestGetGrGidZeroInputUsesNotFoundShape(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetGroupByGID}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGRGID gid=0) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETGRGID gid=0) returned nil response")
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETGRGID gid=0 structVersion = %d, want 0", resp.StructVersion)
	}
}

func TestHandleRequestGetGrGidNSSWinbindOffset32Layout(t *testing.T) {
	group := &ldap.GroupInfo{
		Name:    "ops",
		GID:     5032,
		Members: []string{"carol"},
		SID:     "S-1-5-32-2",
		DN:      "cn=ops,dc=testdomain,dc=local",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, group))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetGroupByGID}
	protocol.SetString(req.Agent[:], "nss_winbind")
	req.Flags = 0x00020000
	binary.LittleEndian.PutUint32(req.Agent[32:36], group.GID)
	req.GID = group.GID

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGRGID nss_winbind offset32) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETGRGID nss_winbind offset32) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("GETGRGID nss_winbind offset32 result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	var wingroup protocol.Wingroup
	reader := bytes.NewReader(resp.Data[:])
	if err := binary.Read(reader, binary.LittleEndian, &wingroup); err != nil {
		t.Fatalf("failed to decode group response: %v", err)
	}
	if got := protocol.ExtractString(wingroup.GRName[:]); got != group.Name {
		t.Fatalf("group name = %q, want %q", got, group.Name)
	}
	if wingroup.GRGID != group.GID {
		t.Fatalf("gid = %d, want %d", wingroup.GRGID, group.GID)
	}
	if got := string(resp.ExtraData); got != "carol\x00" {
		t.Fatalf("extra members = %q, want %q", got, "carol\\x00")
	}
}

func TestHandleRequestGetPwUidNSSWinbindOffset32Layout(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user03",
		UID:           5018,
		GID:           22100,
		Gecos:         "Example User Three",
		HomeDirectory: "/home/user03",
		Shell:         "/bin/bash",
		SID:           "S-1-5-21-749-139-949-5018",
		DN:            "CN=Example User Three,OU=Users,DC=testdomain,DC=local",
	}

	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserByUID}
	protocol.SetString(req.Agent[:], "nss_winbind")
	req.Flags = 0x00020000
	binary.LittleEndian.PutUint32(req.Agent[32:36], user.UID)
	req.UID = user.UID

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWUID nss_winbind offset32) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETPWUID nss_winbind offset32) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("GETPWUID nss_winbind offset32 result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	var passwd protocol.Winpasswd
	reader := bytes.NewReader(resp.Data[:])
	if err := binary.Read(reader, binary.LittleEndian, &passwd); err != nil {
		t.Fatalf("failed to decode passwd response: %v", err)
	}
	if got := protocol.ExtractString(passwd.PWName[:]); got != user.Username {
		t.Fatalf("PWName = %q, want %q", got, user.Username)
	}
	if passwd.PWUID != user.UID {
		t.Fatalf("PWUID = %d, want %d", passwd.PWUID, user.UID)
	}
}

func TestHandleRequestGetGroupsIgnoresNSSWinbindCallerTag(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetGroups}
	protocol.SetString(req.Agent[:], "nss_winbind")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGROUPS caller-tag only) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETGROUPS caller-tag only) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("GETGROUPS caller-tag only result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETGROUPS caller-tag only structVersion = %d, want 0", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 0 {
		t.Fatalf("GETGROUPS caller-tag only count = %d, want 0", got)
	}
	if len(resp.ExtraData) != 0 {
		t.Fatalf("GETGROUPS caller-tag only extra_data length = %d, want 0", len(resp.ExtraData))
	}
}

func TestHandleRequestGetGroupsEmptyResultUsesStructVersionZero(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "root",
		UID:           0,
		GID:           0,
		DN:            "CN=root,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/root",
		Shell:         "/bin/bash",
		Gecos:         "root",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetGroups}
	protocol.SetString(req.Agent[:], "nss_winbind")
	protocol.SetString(req.Agent[32:], "root")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGROUPS empty result) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETGROUPS empty result) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("GETGROUPS empty result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETGROUPS empty result structVersion = %d, want 0", resp.StructVersion)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 0 {
		t.Fatalf("GETGROUPS empty result count = %d, want 0", got)
	}
	if len(resp.ExtraData) != 0 {
		t.Fatalf("GETGROUPS empty result extra_data length = %d, want 0", len(resp.ExtraData))
	}
}
