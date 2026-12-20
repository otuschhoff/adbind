package handlers

import (
	"bytes"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	goLDAP "github.com/otuschhoff/ldap/v3"
)

func TestFormatPamAuthTokenEntries(t *testing.T) {
	entries := formatPamAuthTokenEntries(
		"S-1-5-21-749-139-949-1001",
		[]string{
			"S-1-5-21-749-139-949-1001",
			"S-1-5-21-749-139-949-2002",
			"S-1-5-21-710-131-606-3003",
			"S-1-5-21-749-139-949-2002",
		},
		map[string]struct{}{
			"S-1-5-21-710-131-606-3003": {},
		},
	)

	want := []string{
		"0x000007D2:0x00000007",
		"S-1-5-21-710-131-606-3003:0x20000007",
	}

	if len(entries) != len(want) {
		t.Fatalf("entry count = %d, want %d (%v)", len(entries), len(want), entries)
	}
	for i := range want {
		if entries[i] != want[i] {
			t.Fatalf("entries[%d] = %q, want %q", i, entries[i], want[i])
		}
	}
}

func TestExtractPamAuthUsernameFromCompatOffsets(t *testing.T) {
	var req protocol.WinbinddRequest
	protocol.SetString(req.Agent[:], "wbinfo")
	protocol.SetString(req.Agent[32:], "EXAMPLE\\dana")

	if got := extractPamAuthUsername(&req); got != "dana" {
		t.Fatalf("extractPamAuthUsername(agent[32]) = %q, want %q", got, "dana")
	}

	var reqExtra protocol.WinbinddRequest
	protocol.SetString(reqExtra.Agent[:], "wbinfo")
	protocol.SetString(reqExtra.AgentExtra[40:], "dana")

	if got := extractPamAuthUsername(&reqExtra); got != "dana" {
		t.Fatalf("extractPamAuthUsername(agentExtra[40]) = %q, want %q", got, "dana")
	}
}

func TestExtractPamAuthPasswordFromCompatLayouts(t *testing.T) {
	var reqFull protocol.WinbinddRequest
	protocol.SetString(reqFull.AgentExtra[32:], "AUTHMASK00001")
	if got := extractPamAuthPassword(&reqFull); got != "AUTHMASK00001" {
		t.Fatalf("extractPamAuthPassword(full@agentExtra[32]) = %q, want %q", got, "AUTHMASK00001")
	}

	var reqSplit protocol.WinbinddRequest
	protocol.SetString(reqSplit.Data[:], "AUTHMASK0")
	protocol.SetString(reqSplit.AgentExtra[40:], "TAIL9")
	if got := extractPamAuthPassword(&reqSplit); got != "AUTHMASK0TAIL9" {
		t.Fatalf("extractPamAuthPassword(prefix+tail) = %q, want %q", got, "AUTHMASK0TAIL9")
	}
}

func TestFormatPamAuthTokenEntriesConvertsSIDToRIDWithExplicitAttr(t *testing.T) {
	entries := formatPamAuthTokenEntries(
		"S-1-5-21-749-139-949-9999",
		[]string{
			"S-1-5-21-749-139-949-35830:0x20000007",
			"S-1-5-21-749-139-949-35830:0x20000007",
			"S-1-5-21-749-139-949-38637",
			"S-1-5-21-710-131-606-3003:0x00000007",
		},
		nil,
	)

	want := []string{
		"0x00008BF6:0x20000007",
		"0x000096ED:0x00000007",
		"S-1-5-21-710-131-606-3003:0x00000007",
	}

	if len(entries) != len(want) {
		t.Fatalf("entry count = %d, want %d (%v)", len(entries), len(want), entries)
	}
	for i := range want {
		if entries[i] != want[i] {
			t.Fatalf("entries[%d] = %q, want %q", i, entries[i], want[i])
		}
	}
}

func TestSidDomain(t *testing.T) {
	if got, ok := sidDomain("S-1-5-21-749-139-949-7507"); !ok || got != "S-1-5-21-749-139-949" {
		t.Fatalf("sidDomain(valid) = (%q, %v), want (%q, true)", got, ok, "S-1-5-21-749-139-949")
	}
	if got, ok := sidDomain("RID-7507"); ok || got != "" {
		t.Fatalf("sidDomain(invalid) = (%q, %v), want (\"\", false)", got, ok)
	}
}

func TestFormatPamAuthTokenEntriesExcludesUserRIDAndResource545(t *testing.T) {
	entries := formatPamAuthTokenEntries(
		"S-1-5-21-749-139-949-7507",
		[]string{
			"S-1-5-21-749-139-949-7507",
			"S-1-5-21-749-139-949-545",
			"S-1-5-21-749-139-949-2002",
		},
		map[string]struct{}{
			"S-1-5-21-749-139-949-545": {},
		},
	)

	want := []string{"0x000007D2:0x00000007"}
	if len(entries) != len(want) {
		t.Fatalf("entry count = %d, want %d (%v)", len(entries), len(want), entries)
	}
	for i := range want {
		if entries[i] != want[i] {
			t.Fatalf("entries[%d] = %q, want %q", i, entries[i], want[i])
		}
	}
}

func TestExtractGetGroupsUsernameDoesNotFallbackToFullUserField(t *testing.T) {
	req := &protocol.WinbinddRequest{}
	protocol.SetString(req.Agent[:], "alice")

	username, callerTag := extractGetGroupsUsername(req)
	if username != "" {
		t.Fatalf("extractGetGroupsUsername username = %q, want empty", username)
	}
	if callerTag != "alice" {
		t.Fatalf("extractGetGroupsUsername callerTag = %q, want %q", callerTag, "alice")
	}
}

func TestHandleRequestGetGrNamEmptyInputUsesNotFoundShape(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetGroupByName}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGRNAM empty) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETGRNAM empty) returned nil response")
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETGRNAM empty structVersion = %d, want 0", resp.StructVersion)
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("GETGRNAM empty result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

func TestHandleRequestGetPwNamEmptyInputUsesNotFoundShape(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserByName}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWNAM empty) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETPWNAM empty) returned nil response")
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETPWNAM empty structVersion = %d, want 0", resp.StructVersion)
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("GETPWNAM empty result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

func TestHandleRequestGetPwNamRootExcluded(t *testing.T) {
	rootUser := &ldap.UserInfo{
		Username:      "root",
		UID:           0,
		GID:           0,
		DN:            "CN=root,DC=example,DC=com",
		HomeDirectory: "/root",
		Shell:         "/bin/bash",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(rootUser, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserByName}
	copy(req.Agent[40:], []byte("root\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWNAM root) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETPWNAM root) returned nil response")
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETPWNAM root structVersion = %d, want 0", resp.StructVersion)
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("GETPWNAM root result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

func TestHandleRequestGetPwNamUsesOffset32TargetName(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user03",
		UID:           5018,
		GID:           22100,
		DN:            "CN=user03,DC=testdomain,DC=local",
		HomeDirectory: "/home/user03",
		Shell:         "/bin/tcsh",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserByName}
	copy(req.Agent[32:], []byte("user03\x00"))
	copy(req.Agent[:], []byte("nss_winbind\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWNAM offset32) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETPWNAM offset32) returned nil response")
	}
	if resp.StructVersion != 2 {
		t.Fatalf("GETPWNAM offset32 structVersion = %d, want 2", resp.StructVersion)
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("GETPWNAM offset32 result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	var passwd protocol.Winpasswd
	if err := binary.Read(bytes.NewReader(resp.Data[:binary.Size(passwd)]), binary.LittleEndian, &passwd); err != nil {
		t.Fatalf("failed to decode Winpasswd: %v", err)
	}
	if got := protocol.ExtractString(passwd.PWName[:]); got != "user03" {
		t.Fatalf("GETPWNAM offset32 PWName = %q, want %q", got, "user03")
	}
}

func TestExtractTargetNameFromRequestPrefersAgent32OverTruncatedAgent40(t *testing.T) {
	req := &protocol.WinbinddRequest{}
	copy(req.Agent[:], []byte("nss_winbind\x00"))
	copy(req.Agent[32:], []byte("group1266\x00"))

	got := extractTargetNameFromRequest(req)
	if got != "group1266" {
		t.Fatalf("extractTargetNameFromRequest() = %q, want %q", got, "group1266")
	}
}

func TestHandleRequestProto31GetGrNamOffset32UsesFullGroupName(t *testing.T) {
	group := &ldap.GroupInfo{
		Name:    "group1266",
		GID:     9001,
		DN:      "CN=group1266,DC=testdomain,DC=local",
		Members: []string{"alice"},
	}

	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, group))
	handler.protocolVersion = 31

	req := &protocol.WinbinddRequest{Cmd: 4}
	copy(req.Agent[:], []byte("nss_winbind\x00"))
	copy(req.Agent[32:], []byte("group1266\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(proto31 GETGRNAM offset32) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(proto31 GETGRNAM offset32) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("proto31 GETGRNAM offset32 result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := protocol.ExtractString(resp.Data[0:256]); got != "group1266" {
		t.Fatalf("proto31 GETGRNAM offset32 name = %q, want %q", got, "group1266")
	}
}

func TestHandleRequestGetPwUidZeroExcluded(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserByUID}
	binary.LittleEndian.PutUint32(req.Agent[40:44], 0)
	req.UID = 0

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWUID uid=0) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETPWUID uid=0) returned nil response")
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETPWUID uid=0 structVersion = %d, want 0", resp.StructVersion)
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("GETPWUID uid=0 result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

func TestHandleRequestGetGrNamRootExcluded(t *testing.T) {
	rootGroup := &ldap.GroupInfo{
		Name:    "root",
		GID:     0,
		DN:      "CN=root,DC=example,DC=com",
		Members: []string{"root"},
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, rootGroup))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetGroupByName}
	copy(req.Agent[40:], []byte("root\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGRNAM root) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETGRNAM root) returned nil response")
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETGRNAM root structVersion = %d, want 0", resp.StructVersion)
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("GETGRNAM root result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

func TestFilterExcludedUsers(t *testing.T) {
	users := []*ldapclient.UserInfo{
		{Username: "root", UID: 0},
		{Username: "alice", UID: 1001, GID: 1002},
		{Username: "svc", UID: 0},
	}

	filtered := filterExcludedUsers(users)
	if len(filtered) != 1 {
		t.Fatalf("filterExcludedUsers len = %d, want 1", len(filtered))
	}
	if filtered[0].Username != "alice" {
		t.Fatalf("filterExcludedUsers[0] = %q, want %q", filtered[0].Username, "alice")
	}
}

func TestFilterExcludedUsersForList(t *testing.T) {
	users := []*ldapclient.UserInfo{
		{Username: "root", UID: 0},
		{Username: "alice", UID: 0},
		{Username: "svc", UID: 0},
	}

	filtered := filterExcludedUsersForList(users)
	if len(filtered) != 2 {
		t.Fatalf("filterExcludedUsersForList len = %d, want 2", len(filtered))
	}
	if filtered[0].Username != "alice" {
		t.Fatalf("filterExcludedUsersForList[0] = %q, want %q", filtered[0].Username, "alice")
	}
	if filtered[1].Username != "svc" {
		t.Fatalf("filterExcludedUsersForList[1] = %q, want %q", filtered[1].Username, "svc")
	}
}

func TestFilterExcludedGroups(t *testing.T) {
	groups := []*ldapclient.GroupInfo{
		{Name: "root", GID: 0},
		{Name: "devs", GID: 2001},
		{Name: "ops", GID: 0},
	}

	filtered := filterExcludedGroups(groups)
	if len(filtered) != 1 {
		t.Fatalf("filterExcludedGroups len = %d, want 1", len(filtered))
	}
	if filtered[0].Name != "devs" {
		t.Fatalf("filterExcludedGroups[0] = %q, want %q", filtered[0].Name, "devs")
	}
}

func TestFilterExcludedGroupsForList(t *testing.T) {
	groups := []*ldapclient.GroupInfo{
		{Name: "root", GID: 0},
		{Name: "devs", GID: 0},
		{Name: "ops", GID: 0},
	}

	filtered := filterExcludedGroupsForList(groups)
	if len(filtered) != 2 {
		t.Fatalf("filterExcludedGroupsForList len = %d, want 2", len(filtered))
	}
	if filtered[0].Name != "devs" {
		t.Fatalf("filterExcludedGroupsForList[0] = %q, want %q", filtered[0].Name, "devs")
	}
	if filtered[1].Name != "ops" {
		t.Fatalf("filterExcludedGroupsForList[1] = %q, want %q", filtered[1].Name, "ops")
	}
}

func TestHandleRequestGetGrEnt(t *testing.T) {
	stores := new(persist.Owner)
	defer closeHandlerFixture(t, stores.Close)
	storeDir := t.TempDir()
	if _, err := stores.Open(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("stores.Open() error = %v", err)
	}

	groupEntry := &goLDAP.Entry{DN: "CN=devs,DC=testdomain,DC=local"}
	groupEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "group"}},
		{Name: "cn", Values: []string{"devs"}},
		{Name: "sAMAccountName", Values: []string{"devs"}},
		{Name: "gidNumber", Values: []string{"3001"}},
		{Name: "groupType", Values: []string{"-2147483646"}},
	}
	(ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveEntry("dc1.testdomain.local", groupEntry)
	groupRec, found, err := ldapcache.NewState(nil, stores).LoadObjectRecordByDN("CN=devs,DC=testdomain,DC=local")
	if err != nil {
		t.Fatalf("LoadObjectRecordByDN(group) error = %v", err)
	}
	if !found {
		t.Fatal("group fixture was not persisted")
	}
	groupHasClass := false
	for _, class := range groupRec.Attributes["objectclass"] {
		if strings.EqualFold(class, "group") {
			groupHasClass = true
			break
		}
	}
	if !groupHasClass {
		t.Fatalf("group fixture objectclass missing group: %#v", groupRec.Attributes["objectclass"])
	}

	domainObj, err := domain.New(nil, domain.Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")
	handler.SetDomainObject(domainObj)

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetGroupEntry}
	resp, err := handler.handleGetGrEnt(req)
	if err != nil {
		t.Fatalf("handleGetGrEnt() returned error: %v", err)
	}
	if resp == nil || resp.Result != protocol.WinbindResultOK {
		t.Fatalf("handleGetGrEnt response result = %v", resp)
	}
	count := binary.LittleEndian.Uint32(resp.Data[0:4])
	if count != 1 {
		t.Fatalf("GETGRENT count = %d, want 1", count)
	}
	if len(resp.ExtraData) == 0 {
		t.Fatalf("GETGRENT expected packed data")
	}
}

func TestHandleRequestGetPwEnt(t *testing.T) {
	stores := new(persist.Owner)
	defer closeHandlerFixture(t, stores.Close)
	storeDir := t.TempDir()
	if _, err := stores.Open(filepath.Join(storeDir, "badger")); err != nil {
		t.Fatalf("stores.Open() error = %v", err)
	}

	userEntry := &goLDAP.Entry{DN: "CN=alice,DC=testdomain,DC=local"}
	userEntry.Attributes = []*goLDAP.EntryAttribute{
		{Name: "objectClass", Values: []string{"top", "person", "user"}},
		{Name: "cn", Values: []string{"alice"}},
		{Name: "sAMAccountName", Values: []string{"alice"}},
		{Name: "uidNumber", Values: []string{"1001"}},
		{Name: "gidNumber", Values: []string{"1002"}},
		{Name: "homeDirectory", Values: []string{"/home/alice"}},
		{Name: "loginShell", Values: []string{"/bin/bash"}},
	}
	(ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveEntry("dc1.testdomain.local", userEntry)
	userRec, found, err := ldapcache.NewState(nil, stores).LoadObjectRecordByDN("CN=alice,DC=testdomain,DC=local")
	if err != nil {
		t.Fatalf("LoadObjectRecordByDN(user) error = %v", err)
	}
	if !found {
		t.Fatal("user fixture was not persisted")
	}
	userHasClass := false
	for _, class := range userRec.Attributes["objectclass"] {
		if strings.EqualFold(class, "user") {
			userHasClass = true
			break
		}
	}
	if !userHasClass {
		t.Fatalf("user fixture objectclass missing user: %#v", userRec.Attributes["objectclass"])
	}

	domainObj, err := domain.New(nil, domain.Config{CacheWriter: ldapcache.Writer{State: ldapcache.NewState(nil, stores)}, DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")
	handler.SetDomainObject(domainObj)

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserEntry}
	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWENT) returned error: %v", err)
	}
	if resp == nil || resp.Result != protocol.WinbindResultOK {
		t.Fatalf("GETPWENT response result = %v", resp)
	}
	count := binary.LittleEndian.Uint32(resp.Data[0:4])
	if count != 1 {
		t.Fatalf("GETPWENT count = %d, want 1", count)
	}
	if len(resp.ExtraData) == 0 {
		t.Fatalf("GETPWENT expected packed data")
	}
}

func TestHandleRequestCmd36CompatGetDCNameReturnsFQDNInData(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	domainObj, err := domain.New(nil, domain.Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	domainObj.UpsertDomainDCs("eu.example.com", []domain.CachedDC{{Name: "LABD1-SDC19.eu.example.com", IP: "198.51.100.19"}})
	handler.SetDomainObject(domainObj)

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdGetUserEntry}
	copy(req.Domain[:], "eu.example.com")
	copy(req.Agent[:], "wbinfo")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd36 compat GETDCNAME) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd36 compat GETDCNAME) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd36 compat GETDCNAME result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := protocol.ExtractString(resp.Data[:protocol.WinbindFixedStringLen]); got != "LABD1-SDC19.eu.example.com" {
		t.Fatalf("cmd36 compat GETDCNAME dc fqdn = %q, want %q", got, "LABD1-SDC19.eu.example.com")
	}
	if len(resp.ExtraData) != 0 {
		t.Fatalf("cmd36 compat GETDCNAME extra_data len = %d, want 0", len(resp.ExtraData))
	}
}

// TestHandleInterfaceVersion tests the handleInterfaceVersion method directly
func TestHandleInterfaceVersion(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{}

	resp, err := handler.handleInterfaceVersion(req)
	if err != nil {
		t.Errorf("handleInterfaceVersion() returned error: %v", err)
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("handleInterfaceVersion() result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	version := binary.LittleEndian.Uint32(resp.Data[0:4])
	if version != uint32(testProtocolVersion) {
		t.Errorf("handleInterfaceVersion() version = %d, want %d", version, testProtocolVersion)
	}
}

// TestHandlePing tests the handlePing method directly
func TestHandlePing(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{}

	resp, err := handler.handlePing(req)
	if err != nil {
		t.Errorf("handlePing() returned error: %v", err)
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("handlePing() result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
}

// TestHandleDomainName tests the handleDomainName method directly
func TestHandleDomainName(t *testing.T) {
	expectedDomain := "MYDOMAIN"
	handler := newTestHandler(expectedDomain, "mydomain.local")

	req := &protocol.WinbinddRequest{}

	resp, err := handler.handleDomainName(req)
	if err != nil {
		t.Errorf("handleDomainName() returned error: %v", err)
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("handleDomainName() result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	domainStr := protocol.ExtractString(resp.Data[:])
	if domainStr != expectedDomain {
		t.Errorf("handleDomainName() domain = %q, want %q", domainStr, expectedDomain)
	}
}

// TestHandleNetbiosName tests the handleNetbiosName method directly
func TestHandleNetbiosName(t *testing.T) {
	expectedDomain := "MYDOMAIN"
	handler := newTestHandler(expectedDomain, "mydomain.local")

	req := &protocol.WinbinddRequest{}

	resp, err := handler.handleNetbiosName(req)
	if err != nil {
		t.Errorf("handleNetbiosName() returned error: %v", err)
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("handleNetbiosName() result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	netbiosStr := protocol.ExtractString(resp.Data[:])
	expected := expectedNetbiosName(expectedDomain)
	if netbiosStr != expected {
		t.Errorf("handleNetbiosName() netbios = %q, want %q", netbiosStr, expected)
	}
}

// TestHandleDomainNameWithADClient tests that WINBINDD_DOMAIN_NAME returns the domain-backed netbios name
func TestHandleDomainNameWithADClient(t *testing.T) {
	expectedNetbios := "EXAMPLE"

	handler := newTestHandler(expectedNetbios, "testdomain.local")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdDomainName,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(DOMAIN_NAME) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(DOMAIN_NAME) returned nil response")
	}

	// Extract domain name from response
	domainStr := protocol.ExtractString(resp.Data[:])
	if domainStr != expectedNetbios {
		t.Errorf("DOMAIN_NAME returned %q, want %q", domainStr, expectedNetbios)
	}
}

// TestHandleDomainNameFallback tests fallback to configured domain when AD fetch fails
func TestHandleDomainNameFallback(t *testing.T) {
	expectedFallback := "FALLBACK"

	// No domain/ad/ldap provider: should fall back to configured domain.
	handler := newTestHandler(expectedFallback, "testdomain.local")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdDomainName,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(DOMAIN_NAME) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(DOMAIN_NAME) returned nil response")
	}

	// Extract domain name from response - should fall back to configured domain
	domainStr := protocol.ExtractString(resp.Data[:])
	if domainStr != expectedFallback {
		t.Errorf("DOMAIN_NAME returned %q, want %q (fallback)", domainStr, expectedFallback)
	}
}

func TestHandleDomainNameFallbackPrefersConfiguredNetbiosName(t *testing.T) {
	// Simulate auto-derived Domain.Name (first DNS label) being wrong for NetBIOS.
	handler := newTestHandler("EU", "eu.example.com")
	handler.config.Domain.NetbiosName = "LABD"

	resp, err := handler.HandleRequest(&protocol.WinbinddRequest{Cmd: protocol.WinbindCmdDomainName})
	if err != nil {
		t.Fatalf("HandleRequest(DOMAIN_NAME) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(DOMAIN_NAME) returned nil response")
	}

	if got := protocol.ExtractString(resp.Data[:]); got != "LABD" {
		t.Fatalf("DOMAIN_NAME returned %q, want %q", got, "LABD")
	}
}

func TestHandleDomainNameDoesNotUseAutoDerivedDomainName(t *testing.T) {
	// Domain.Name may be auto-derived from DNS first label (EU), which is not
	// authoritative for cmd34. Without a real/configured NetBIOS name, return error.
	handler := newTestHandler("EU", "eu.example.com")
	handler.config.Domain.NameAuto = true
	handler.config.Domain.NetbiosName = ""

	resp, err := handler.HandleRequest(&protocol.WinbinddRequest{Cmd: protocol.WinbindCmdDomainName})
	if err == nil {
		t.Fatal("HandleRequest(DOMAIN_NAME) expected error when only auto-derived Domain.Name is available")
	}
	if resp == nil {
		t.Fatal("HandleRequest(DOMAIN_NAME) returned nil response")
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("DOMAIN_NAME result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

// TestHandleRequestDsGetDCName tests handling WINBINDD_DSGETDCNAME requests
func TestHandleRequestDsGetDCName(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")
	domainObj, err := domain.New(nil, domain.Config{
		DNSDomain:          "testdomain.local",
		KerberosKeytab:     "test.keytab",
		KerberosPrincipal:  "host/test@TESTDOMAIN.LOCAL",
		SiteRescanInterval: 12,
	})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	handler.SetDomainObject(domainObj)

	domainObj.UpsertDomainInfo("testdomain.local", domain.Info{
		GUID:          "12345678-1234-5678-1234-567812345678",
		GUIDFetched:   true,
		Forest:        "forest.local",
		ForestFetched: true,
		Sites:         []string{"Site1", "Site2"},
		ClientSite:    "Site1",
	})
	domainObj.UpsertDomainDCs("testdomain.local", []domain.CachedDC{{Name: "DC01.testdomain.local", IP: "192.168.1.100"}})

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdDSGetDCName,
	}
	copy(req.Domain[:], "testdomain.local")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(DSGETDCNAME) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(DSGETDCNAME) returned nil response")
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("DSGETDCNAME response result = %d, want %d (WINBINDD_OK)", resp.Result, protocol.WinbindResultOK)
	}

	// Verify the response contains expected fields
	// dc_unc starts at offset 0
	dcUNC := protocol.ExtractString(resp.Data[0:256])
	if dcUNC != "\\\\DC01.testdomain.local" {
		t.Errorf("dc_unc = %q, want %q", dcUNC, "\\\\DC01.testdomain.local")
	}

	// dc_address starts at offset 256
	dcAddress := protocol.ExtractString(resp.Data[256:512])
	if dcAddress != "\\\\192.168.1.100" {
		t.Errorf("dc_address = %q, want %q", dcAddress, "\\\\192.168.1.100")
	}

	// dc_address_type is at offset 512 (uint32, little-endian)
	dcAddressType := binary.LittleEndian.Uint32(resp.Data[512:516])
	if dcAddressType != 1 {
		t.Errorf("dc_address_type = %d, want 1 (INET)", dcAddressType)
	}

	// domain_guid starts at offset 516
	domainGUID := protocol.ExtractString(resp.Data[516:772])
	if domainGUID != "12345678-1234-5678-1234-567812345678" {
		t.Errorf("domain_guid = %q, want %q", domainGUID, "12345678-1234-5678-1234-567812345678")
	}

	// domain_name starts at offset 772
	domainName := protocol.ExtractString(resp.Data[772:1028])
	if domainName != "testdomain.local" {
		t.Errorf("domain_name = %q, want %q", domainName, "testdomain.local")
	}

	// forest_name starts at offset 1028
	forestName := protocol.ExtractString(resp.Data[1028:1284])
	if forestName != "forest.local" {
		t.Errorf("forest_name = %q, want %q", forestName, "forest.local")
	}

	// client_site_name starts at offset 1544
	clientSite := protocol.ExtractString(resp.Data[1544:1800])
	if clientSite != "Site1" {
		t.Errorf("client_site_name = %q, want %q", clientSite, "Site1")
	}
}

func TestNormalizeDomainForLookupUsesDomainTrustedCache(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")
	domainObj, err := domain.New(nil, domain.Config{
		DNSDomain:         "testdomain.local",
		KerberosKeytab:    "test.keytab",
		KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL",
	})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	handler.SetDomainObject(domainObj)

	domainObj.UpsertTrustedDomains([]ldapclient.TrustedDomainInfo{{
		Domain:    "CHILD",
		DNSDomain: "child.testdomain.local",
		Online:    true,
	}})

	resolved := domainObj.NormalizeDomainForLookup("CHILD", handler.config.Domain.NetbiosName)
	if resolved != "child.testdomain.local" {
		t.Fatalf("NormalizeDomainForLookup(CHILD) = %q, want %q", resolved, "child.testdomain.local")
	}
}

func TestHandleRequestDsGetDCNameTrustedDomainFromCache(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")
	domainObj, err := domain.New(nil, domain.Config{
		DNSDomain:         "testdomain.local",
		KerberosKeytab:    "test.keytab",
		KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL",
	})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	handler.SetDomainObject(domainObj)

	domainObj.UpsertTrustedDomains([]ldapclient.TrustedDomainInfo{{
		Domain:    "CHILD",
		DNSDomain: "child.testdomain.local",
		Online:    true,
	}})
	domainObj.UpsertDomainInfo("child.testdomain.local", domain.Info{
		GUID:          "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		GUIDFetched:   true,
		Forest:        "testdomain.local",
		ForestFetched: true,
		Sites:         []string{"Child-Site"},
		ClientSite:    "Child-Site",
	})
	domainObj.UpsertDomainDCs("child.testdomain.local", []domain.CachedDC{{Name: "CHILDDC.child.testdomain.local", IP: "192.168.2.50"}})

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdDSGetDCName}
	copy(req.Domain[:], "CHILD")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(DSGETDCNAME trusted) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(DSGETDCNAME trusted) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("DSGETDCNAME trusted response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	dcUNC := protocol.ExtractString(resp.Data[0:256])
	if dcUNC != "\\\\CHILDDC.child.testdomain.local" {
		t.Fatalf("dc_unc = %q, want %q", dcUNC, "\\\\CHILDDC.child.testdomain.local")
	}
	domainGUID := protocol.ExtractString(resp.Data[516:772])
	if domainGUID != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" {
		t.Fatalf("domain_guid = %q, want %q", domainGUID, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
	}
	forestName := protocol.ExtractString(resp.Data[1028:1284])
	if forestName != "testdomain.local" {
		t.Fatalf("forest_name = %q, want %q", forestName, "testdomain.local")
	}
}

func TestHandleRequestDsGetDCNameTrustedDomainFallsBackPrimaryDC(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")
	domainObj, err := domain.New(nil, domain.Config{
		DNSDomain:         "testdomain.local",
		KerberosKeytab:    "test.keytab",
		KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL",
	})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	handler.SetDomainObject(domainObj)

	domainObj.UpsertTrustedDomains([]ldapclient.TrustedDomainInfo{{
		Domain:    "CHILD",
		DNSDomain: "child.testdomain.local",
		Online:    true,
	}})
	domainObj.UpsertDomainInfo("child.testdomain.local", domain.Info{
		GUID:          "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
		GUIDFetched:   true,
		Forest:        "testdomain.local",
		ForestFetched: true,
	})

	// No trusted-domain DC entries on purpose; provide primary-domain DC fallback.
	domainObj.UpsertDomainDCs("testdomain.local", []domain.CachedDC{{Name: "PDC.testdomain.local", IP: "192.168.1.10"}})

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdDSGetDCName}
	copy(req.Domain[:], "CHILD")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(DSGETDCNAME trusted fallback) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(DSGETDCNAME trusted fallback) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("DSGETDCNAME trusted fallback response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	dcUNC := protocol.ExtractString(resp.Data[0:256])
	if dcUNC != "\\\\PDC.testdomain.local" {
		t.Fatalf("dc_unc = %q, want %q", dcUNC, "\\\\PDC.testdomain.local")
	}
	domainGUID := protocol.ExtractString(resp.Data[516:772])
	if domainGUID != "bbbbbbbb-cccc-dddd-eeee-ffffffffffff" {
		t.Fatalf("domain_guid = %q, want %q", domainGUID, "bbbbbbbb-cccc-dddd-eeee-ffffffffffff")
	}
}
