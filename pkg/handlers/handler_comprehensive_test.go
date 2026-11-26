package handlers

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unsafe"

	goLDAP "github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/config"
	dom "github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldapquery"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/testutil"
)

func newTestHandlerWithLDAP(t *testing.T, netbiosDomain, dnsDomain string, ldapClient ldap.Client) *Handler {
	t.Helper()
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	if _, err := persist.InitializeGlobal(filepath.Join(t.TempDir(), "cache")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := persist.CloseGlobal(); err != nil {
			t.Error(err)
		}
	})
	cfg := &config.Config{
		Domain: config.DomainConfig{
			DNSDomain:             dnsDomain,
			TrustDomainRescanMins: 60,
			DCRescanMins:          60,
			SiteRescanMins:        720,
		},
	}

	domainObj, err := dom.New(dom.Config{
		DNSDomain:          dnsDomain,
		KerberosKeytab:     "test.keytab",
		KerberosPrincipal:  "host/test@" + strings.ToUpper(dnsDomain),
		SiteRescanInterval: 12,
	})
	if err != nil {
		panic(err)
	}

	domainDN := "DC=" + strings.ReplaceAll(dnsDomain, ".", ",DC=")
	domainObj.UpsertObjectRecord(domainDN, map[string][]string{
		"objectClass": {"top", "domainDNS"},
		"objectSid":   {"S-1-5-21-921433537-112512025-969971156"},
	})
	domainObj.UpsertObjectRecord("CN="+netbiosDomain+",CN=Partitions,CN=Configuration,"+domainDN, map[string][]string{
		"objectClass": {"top", "crossRef"},
		"nETBIOSName": {netbiosDomain},
	})
	if hostname, err := os.Hostname(); err == nil && hostname != "" {
		shortHostname := hostname
		if idx := strings.Index(shortHostname, "."); idx != -1 {
			shortHostname = shortHostname[:idx]
		}
		hostDN := "CN=" + strings.ToUpper(shortHostname) + ",CN=Computers," + domainDN
		domainObj.UpsertObjectRecord(hostDN, map[string][]string{
			"objectClass":    {"top", "computer"},
			"sAMAccountName": {strings.ToUpper(shortHostname) + "$"},
			"objectSid":      {"S-1-5-21-921433537-112512025-969971156-1001"},
			"dNSHostName":    {shortHostname + "." + dnsDomain},
		})
	}

	if ldapClient != nil {
		populateTestHandlerDirectory(domainObj, ldapClient)
	}

	handler := NewHandlerWithLDAP(nil, ldapClient, netbiosDomain, dnsDomain, testProtocolVersion, cfg)
	handler.SetDomainObject(domainObj)
	return handler
}

func populateTestHandlerDirectory(domainObj *dom.Domain, ldapClient ldap.Client) {
	if users, err := ldapClient.ListUsers(); err == nil {
		for _, user := range users {
			if user == nil {
				continue
			}
			domainObj.UpsertObjectRecord(user.DN, map[string][]string{
				"objectClass":       {"top", "person", "user"},
				"sAMAccountName":    {user.Username},
				"objectSid":         {user.SID},
				"uidNumber":         {fmt.Sprintf("%d", user.UID)},
				"gidNumber":         {fmt.Sprintf("%d", user.GID)},
				"displayName":       {user.Gecos},
				"cn":                {user.Gecos},
				"unixHomeDirectory": {user.HomeDirectory},
				"loginShell":        {user.Shell},
			})
		}
	}
	if groups, err := ldapClient.ListGroups(); err == nil {
		for _, group := range groups {
			if group == nil {
				continue
			}
			domainObj.UpsertObjectRecord(group.DN, map[string][]string{
				"objectClass":    {"top", "group"},
				"sAMAccountName": {group.Name},
				"objectSid":      {group.SID},
				"gidNumber":      {fmt.Sprintf("%d", group.GID)},
				"member":         group.Members,
			})
		}
	}
}

func newMockLDAPClient(user *ldap.UserInfo, group *ldap.GroupInfo) *testutil.MockLDAPClient {
	client := testutil.NewMockLDAPClient()
	if user != nil {
		client.UserSearcher.SetUser(user.Username, user)
	}
	if group != nil {
		client.GroupSearcher.SetGroup(group.Name, group)
	}
	return client
}

type emptyLDAPSearcher struct{}

func (emptyLDAPSearcher) Search(*goLDAP.SearchRequest) (*goLDAP.SearchResult, error) {
	return &goLDAP.SearchResult{}, nil
}

func newEmptyADClientForTests() *ldapclient.ADClient {
	client := &ldapclient.ADClient{}
	executor := ldapquery.NewQueryExecutor(emptyLDAPSearcher{}, "DC=example,DC=com", 0)
	field := reflect.ValueOf(client).Elem().FieldByName("queryExecutor")
	reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(executor))
	return client
}

// TestHandlerRequestTable tests multiple request types with table-driven tests
func TestHandlerRequestTable(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	tests := []struct {
		name       string
		cmd        uint32
		wantResult uint32
	}{
		{
			name:       "PING request",
			cmd:        protocol.WINBINDD_PING,
			wantResult: protocol.WINBINDD_OK,
		},
		{
			name:       "INTERFACE_VERSION_OP request",
			cmd:        protocol.WINBINDD_INTERFACE_VERSION_OP,
			wantResult: protocol.WINBINDD_OK,
		},
		{
			name:       "INFO request",
			cmd:        protocol.WINBINDD_INFO,
			wantResult: protocol.WINBINDD_OK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &protocol.WinbinddRequest{
				Cmd: tt.cmd,
			}

			resp, err := handler.HandleRequest(req)
			if err != nil {
				t.Errorf("HandleRequest failed: %v", err)
			}
			if resp == nil {
				t.Fatal("HandleRequest returned nil response")
			}
			if resp.Result != tt.wantResult {
				t.Errorf("response result = %d, want %d", resp.Result, tt.wantResult)
			}
		})
	}
}

// TestHandlerInterfaceVersion tests the interface version response
func TestHandlerInterfaceVersion(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_INTERFACE_VERSION_OP,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest failed: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest returned nil response")
	}

	// Check that version is encoded in response
	if len(resp.Data) < 4 {
		t.Errorf("response data too short: got %d bytes, want at least 4", len(resp.Data))
	}

	version := binary.LittleEndian.Uint32(resp.Data[0:4])
	if version != 32 && version != 33 {
		t.Errorf("version = %d, expected 32 or 33", version)
	}
}

// TestHandlerInfoResponse tests the INFO response format
func TestHandlerInfoResponse(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_INFO,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest failed: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest returned nil response")
	}
	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("result = %d, want WINBINDD_OK", resp.Result)
	}

	// Response should contain domain and netbios name info
	if len(resp.Data) == 0 {
		t.Error("response data is empty")
	}
}

// TestHandlerPingResponse tests basic ping functionality
func TestHandlerPingResponse(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_PING,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest failed: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest returned nil response")
	}
	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("result = %d, want WINBINDD_OK", resp.Result)
	}
}

// TestHandlerSequentialRequests tests multiple requests to same handler
func TestHandlerSequentialRequests(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	requests := []struct {
		name string
		cmd  uint32
	}{
		{"Ping 1", protocol.WINBINDD_PING},
		{"Version", protocol.WINBINDD_INTERFACE_VERSION_OP},
		{"Ping 2", protocol.WINBINDD_PING},
		{"Info", protocol.WINBINDD_INFO},
		{"Ping 3", protocol.WINBINDD_PING},
	}

	for _, req := range requests {
		t.Run(req.name, func(t *testing.T) {
			r := &protocol.WinbinddRequest{
				Cmd: req.cmd,
			}

			resp, err := handler.HandleRequest(r)
			if err != nil {
				t.Errorf("HandleRequest failed: %v", err)
			}
			if resp == nil {
				t.Fatal("HandleRequest returned nil response")
			}
			if resp.Result != protocol.WINBINDD_OK {
				t.Errorf("result = %d, want WINBINDD_OK", resp.Result)
			}
		})
	}
}

// TestHandlerResponseComplete tests response structure completeness
func TestHandlerResponseComplete(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_INFO,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest failed: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest returned nil response")
	}

	// Check response structure
	if resp.Result != protocol.WINBINDD_OK && resp.Result != protocol.WINBINDD_ERROR {
		t.Errorf("response result = %d, not a valid winbindd result", resp.Result)
	}

	// Data should be present for INFO
	if len(resp.Data) == 0 {
		t.Error("INFO response should have data")
	}
}

// TestHandlerWithDifferentDomains tests handler with different domain configurations
func TestHandlerWithDifferentDomains(t *testing.T) {
	domains := []struct {
		domain    string
		dnsDomain string
	}{
		{"DOMAIN1", "domain1.local"},
		{"DOMAIN2", "domain2.com"},
		{"TEST", "test.example.com"},
	}

	for _, d := range domains {
		t.Run(d.domain, func(t *testing.T) {
			handler := newTestHandler(d.domain, d.dnsDomain)

			if handler.domain != d.domain {
				t.Errorf("domain = %q, want %q", handler.domain, d.domain)
			}
			if handler.dnsDomain != d.dnsDomain {
				t.Errorf("dnsDomain = %q, want %q", handler.dnsDomain, d.dnsDomain)
			}

			// Test basic request
			req := &protocol.WinbinddRequest{
				Cmd: protocol.WINBINDD_PING,
			}

			resp, err := handler.HandleRequest(req)
			if err != nil {
				t.Errorf("HandleRequest failed: %v", err)
			}
			if resp == nil || resp.Result != protocol.WINBINDD_OK {
				t.Errorf("PING failed for domain %s", d.domain)
			}
		})
	}
}

// TestHandlerWithCustomConfig tests handler with custom configuration
func TestHandlerWithCustomConfig(t *testing.T) {
	cfg := &config.Config{
		Domain: config.DomainConfig{
			DNSDomain:             "custom.local",
			TrustDomainRescanMins: 120,
			DCRescanMins:          90,
			SiteRescanMins:        1440,
		},
	}

	handler := NewHandler(nil, "CUSTOM", "custom.local", 32, cfg)

	if handler.domain != "CUSTOM" {
		t.Errorf("domain = %q, want CUSTOM", handler.domain)
	}

	// Test that handler works with custom config
	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_PING,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest failed: %v", err)
	}
	if resp == nil || resp.Result != protocol.WINBINDD_OK {
		t.Error("PING failed with custom config")
	}
}

// TestHandlerProtocolVersions tests handler with different protocol versions
func TestHandlerProtocolVersions(t *testing.T) {
	versions := []int{32, 33}

	cfg := &config.Config{
		Domain: config.DomainConfig{
			DNSDomain:             "example.com",
			TrustDomainRescanMins: 60,
			DCRescanMins:          60,
			SiteRescanMins:        720,
		},
	}

	for _, ver := range versions {
		t.Run(fmt.Sprintf("protocol %d", ver), func(t *testing.T) {
			handler := NewHandler(nil, "EXAMPLE", "example.com", ver, cfg)

			if handler.protocolVersion != ver {
				t.Errorf("protocolVersion = %d, want %d", handler.protocolVersion, ver)
			}

			// Test that handler works with different versions
			req := &protocol.WinbinddRequest{
				Cmd: protocol.WINBINDD_INTERFACE_VERSION_OP,
			}

			resp, err := handler.HandleRequest(req)
			if err != nil {
				t.Errorf("HandleRequest failed: %v", err)
			}
			if resp == nil || resp.Result != protocol.WINBINDD_OK {
				t.Errorf("INTERFACE_VERSION failed with protocol %d", ver)
			}

			// Check reported version
			if len(resp.Data) >= 4 {
				reportedVer := binary.LittleEndian.Uint32(resp.Data[0:4])
				if int(reportedVer) != ver {
					t.Errorf("reported version = %d, want %d", reportedVer, ver)
				}
			}
		})
	}
}

// TestHandlerErrorResponse tests error condition handling
func TestHandlerErrorResponse(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	// Send unknown command - should return error or handle gracefully
	req := &protocol.WinbinddRequest{
		Cmd: 99999, // Invalid command
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		// Error is acceptable for invalid command
		return
	}

	// If no error, response should indicate failure
	if resp != nil {
		if resp.Result == protocol.WINBINDD_OK {
			t.Error("should not return OK for invalid command")
		}
	}
}

// TestHandlerResponseBuffer tests that response buffer is properly encoded
func TestHandlerResponseBuffer(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_INTERFACE_VERSION_OP,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest failed: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest returned nil response")
	}

	// Verify response has data
	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("response result = %d, want WINBINDD_OK", resp.Result)
	}

	// Check that response data is present and valid
	if len(resp.Data) < 4 {
		t.Error("response data too short for version information")
	}
}

// TestHandlerConsistency tests handler consistency across multiple calls
func TestHandlerConsistency(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_INTERFACE_VERSION_OP,
	}

	// Call multiple times and ensure consistent results
	results := make([]uint32, 3)
	for i := 0; i < 3; i++ {
		resp, err := handler.HandleRequest(req)
		if err != nil {
			t.Errorf("call %d: HandleRequest failed: %v", i+1, err)
			return
		}
		if resp == nil {
			t.Errorf("call %d: got nil response", i+1)
			return
		}

		if len(resp.Data) >= 4 {
			results[i] = binary.LittleEndian.Uint32(resp.Data[0:4])
		}
	}

	// All results should be identical
	for i := 1; i < len(results); i++ {
		if results[i] != results[0] {
			t.Errorf("inconsistent results: call 1 = %d, call %d = %d", results[0], i+1, results[i])
		}
	}
}

func TestHandlerGetPwNam(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "alice",
		UID:           1001,
		GID:           1002,
		Gecos:         "Alice User",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		SID:           "S-1-5-21-1",
		DN:            "cn=alice,dc=example,dc=com",
	}

	client := newMockLDAPClient(user, nil)
	handler := newTestHandlerWithLDAP(t, "EXAMPLE", "example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_GETPWNAM}
	protocol.SetString(req.Agent[40:], "EXAMPLE\\alice")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWNAM) failed: %v", err)
	}
	if resp.Result != protocol.WINBINDD_OK {
		t.Fatalf("GETPWNAM result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	var passwd protocol.Winpasswd
	reader := bytes.NewReader(resp.Data[:])
	if err := binary.Read(reader, binary.LittleEndian, &passwd); err != nil {
		t.Fatalf("failed to decode passwd response: %v", err)
	}

	if got := protocol.ExtractString(passwd.PWName[:]); got != user.Username {
		t.Fatalf("username = %q, want %q", got, user.Username)
	}
	if passwd.PWUID != user.UID {
		t.Fatalf("uid = %d, want %d", passwd.PWUID, user.UID)
	}
	if passwd.PWGID != user.GID {
		t.Fatalf("gid = %d, want %d", passwd.PWGID, user.GID)
	}
	if got := protocol.ExtractString(passwd.PWDir[:]); got != user.HomeDirectory {
		t.Fatalf("home = %q, want %q", got, user.HomeDirectory)
	}
	if got := protocol.ExtractString(passwd.PWShell[:]); got != user.Shell {
		t.Fatalf("shell = %q, want %q", got, user.Shell)
	}
}

func TestHandlerGetPwUid(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "bob",
		UID:           2001,
		GID:           2002,
		Gecos:         "Bob User",
		HomeDirectory: "/home/bob",
		Shell:         "/bin/zsh",
		SID:           "S-1-5-21-2",
		DN:            "cn=bob,dc=example,dc=com",
	}

	client := newMockLDAPClient(user, nil)
	handler := newTestHandlerWithLDAP(t, "EXAMPLE", "example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_GETPWUID}
	req.UID = user.UID

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWUID) failed: %v", err)
	}
	if resp.Result != protocol.WINBINDD_OK {
		t.Fatalf("GETPWUID result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	var passwd protocol.Winpasswd
	reader := bytes.NewReader(resp.Data[:])
	if err := binary.Read(reader, binary.LittleEndian, &passwd); err != nil {
		t.Fatalf("failed to decode passwd response: %v", err)
	}

	if got := protocol.ExtractString(passwd.PWName[:]); got != user.Username {
		t.Fatalf("username = %q, want %q", got, user.Username)
	}
	if got := protocol.ExtractString(passwd.PWPasswd[:]); got != "x" {
		t.Fatalf("passwd = %q, want %q", got, "x")
	}
	if passwd.PWUID != user.UID {
		t.Fatalf("uid = %d, want %d", passwd.PWUID, user.UID)
	}
	if passwd.PWGID != user.GID {
		t.Fatalf("gid = %d, want %d", passwd.PWGID, user.GID)
	}
	if got := protocol.ExtractString(passwd.PWGecos[:]); got != user.Gecos {
		t.Fatalf("gecos = %q, want %q", got, user.Gecos)
	}
	if got := protocol.ExtractString(passwd.PWDir[:]); got != user.HomeDirectory {
		t.Fatalf("home = %q, want %q", got, user.HomeDirectory)
	}
	if got := protocol.ExtractString(passwd.PWShell[:]); got != user.Shell {
		t.Fatalf("shell = %q, want %q", got, user.Shell)
	}
}

func TestHandlerGetPwUidNotFoundUsesEmptyPasswdShape(t *testing.T) {
	cfg := &config.Config{
		Domain: config.DomainConfig{
			DNSDomain:             "example.com",
			TrustDomainRescanMins: 60,
			DCRescanMins:          60,
			SiteRescanMins:        720,
		},
	}
	handler := NewHandlerWithLDAP(newEmptyADClientForTests(), newMockLDAPClient(nil, nil), "EXAMPLE", "example.com", testProtocolVersion, cfg)

	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_GETPWUID}
	req.UID = 12345

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETPWUID not-found) failed: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(GETPWUID not-found) returned nil response")
	}
	if resp.Result != protocol.WINBINDD_ERROR {
		t.Fatalf("GETPWUID not-found result = %d, want %d", resp.Result, protocol.WINBINDD_ERROR)
	}
	if resp.StructVersion != 0 {
		t.Fatalf("GETPWUID not-found structVersion = %d, want 0", resp.StructVersion)
	}
	if got := protocol.ExtractString(resp.Data[:]); got != "" {
		t.Fatalf("GETPWUID not-found passwd name = %q, want empty", got)
	}
}

func TestHandlerGetGrNam(t *testing.T) {
	group := &ldap.GroupInfo{
		Name:    "devs",
		GID:     3001,
		Members: []string{"alice", "bob"},
		SID:     "S-1-5-32-1",
		DN:      "cn=devs,dc=example,dc=com",
	}

	client := newMockLDAPClient(nil, group)
	handler := newTestHandlerWithLDAP(t, "EXAMPLE", "example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_GETGRNAM}
	protocol.SetString(req.Agent[40:], "EXAMPLE\\devs")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGRNAM) failed: %v", err)
	}
	if resp.Result != protocol.WINBINDD_OK {
		t.Fatalf("GETGRNAM result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	if got := protocol.ExtractString(resp.Data[0:256]); got != group.Name {
		t.Fatalf("group name = %q, want %q", got, group.Name)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[512:516]); got != group.GID {
		t.Fatalf("gid = %d, want %d", got, group.GID)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[516:520]); uint64(got) != uint64(len(group.Members)) {
		t.Fatalf("members = %d, want %d", got, len(group.Members))
	}

	wantMembers := strings.Join(group.Members, ",") + "\x00"
	if got := string(resp.ExtraData); got != wantMembers {
		t.Fatalf("extra members = %q, want %q", got, wantMembers)
	}
}

func TestHandlerGetGrNamMemberDNRequiresSAMResolution(t *testing.T) {
	group := &ldap.GroupInfo{
		Name: "unix-team",
		GID:  5000,
		Members: []string{
			"CN=UNIX Username: alice,OU=Users,DC=example,DC=com",
			"CN=Bob Example,OU=Users,DC=example,DC=com",
			"CN=UNIX Username: tool,OU=Users,DC=example,DC=com",
		},
		SID: "S-1-5-32-3",
		DN:  "cn=unix-team,dc=example,dc=com",
	}

	client := newMockLDAPClient(nil, group)
	handler := newTestHandlerWithLDAP(t, "EXAMPLE", "example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_GETGRNAM}
	protocol.SetString(req.Agent[40:], "EXAMPLE\\unix-team")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGRNAM) failed: %v", err)
	}
	if resp.Result != protocol.WINBINDD_OK {
		t.Fatalf("GETGRNAM result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	if got := string(resp.ExtraData); got != "\x00" {
		t.Fatalf("extra members = %q, want %q when SAM resolution fails", got, "\\x00")
	}
}

func TestHandlerGetGrGid(t *testing.T) {
	group := &ldap.GroupInfo{
		Name:    "ops",
		GID:     4001,
		Members: []string{"carol"},
		SID:     "S-1-5-32-2",
		DN:      "cn=ops,dc=example,dc=com",
	}

	client := newMockLDAPClient(nil, group)
	handler := newTestHandlerWithLDAP(t, "EXAMPLE", "example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_GETGRGID}
	req.GID = group.GID

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(GETGRGID) failed: %v", err)
	}
	if resp.Result != protocol.WINBINDD_OK {
		t.Fatalf("GETGRGID result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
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
	if uint64(wingroup.NumGrMem) != uint64(len(group.Members)) {
		t.Fatalf("members = %d, want %d", wingroup.NumGrMem, len(group.Members))
	}

	if got := string(resp.ExtraData); got != "carol\x00" {
		t.Fatalf("extra members = %q, want %q", got, "carol\\x00")
	}
}

func TestHandlerPamAuth(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "dana",
		UID:           5001,
		GID:           5002,
		Gecos:         "Dana User",
		HomeDirectory: "/home/dana",
		Shell:         "/bin/sh",
		SID:           "S-1-5-21-3",
		DN:            "cn=dana,dc=example,dc=com",
	}

	tests := []struct {
		name         string
		client       *testutil.MockLDAPClient
		username     string
		password     string
		wantError    bool
		wantCode     uint32
		wantStruct   uint32
		wantNT       uint32
		wantPAM      uint32
		wantStatus   string
		wantMessage  string
		wantAuthByte uint8
	}{
		{
			name:         "auth success",
			client:       newMockLDAPClient(user, nil),
			username:     "EXAMPLE\\dana",
			password:     "secret",
			wantError:    false,
			wantCode:     protocol.WINBINDD_OK,
			wantStruct:   2,
			wantNT:       0,
			wantPAM:      0,
			wantStatus:   "NT_STATUS_OK",
			wantMessage:  "The operation completed successfully.",
			wantAuthByte: 1,
		},
		{
			name:         "auth missing user",
			client:       newMockLDAPClient(nil, nil),
			username:     "EXAMPLE\\missing",
			password:     "secret",
			wantError:    true,
			wantCode:     protocol.WINBINDD_ERROR,
			wantStruct:   0,
			wantNT:       0xC0000064,
			wantPAM:      10,
			wantStatus:   "NT_STATUS_NO_SUCH_USER",
			wantMessage:  "The specified account does not exist.",
			wantAuthByte: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			handler := newTestHandlerWithLDAP(t, "EXAMPLE", "example.com", tt.client)

			req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_PAM_AUTH}
			protocol.SetString(req.Agent[:], "pam_winbind")
			protocol.SetString(req.Agent[40:], tt.username)
			protocol.SetString(req.Data[:], tt.password)

			resp, err := handler.HandleRequest(req)
			if tt.wantError && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tt.wantError && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if resp == nil {
				t.Fatalf("nil response")
			}
			if resp.Result != tt.wantCode {
				t.Fatalf("result = %d, want %d", resp.Result, tt.wantCode)
			}
			if resp.StructVersion != tt.wantStruct {
				t.Fatalf("struct_version = %d, want %d", resp.StructVersion, tt.wantStruct)
			}

			gotNTStatusCode := binary.LittleEndian.Uint32(resp.Data[0:4])
			gotPamErr := binary.LittleEndian.Uint32(resp.Data[516:520])
			gotStatus := protocol.ExtractString(resp.Data[4 : 4+protocol.FSTRING_LEN])
			gotMessage := protocol.ExtractString(resp.Data[4+protocol.FSTRING_LEN : 4+2*protocol.FSTRING_LEN])
			gotAuthByte := resp.Data[804]
			if gotNTStatusCode != tt.wantNT {
				t.Fatalf("nt_status_code = 0x%08x, want 0x%08x", gotNTStatusCode, tt.wantNT)
			}
			if gotPamErr != tt.wantPAM {
				t.Fatalf("pam_error = %d, want %d", gotPamErr, tt.wantPAM)
			}
			if gotStatus != tt.wantStatus {
				t.Fatalf("nt_status = %q, want %q", gotStatus, tt.wantStatus)
			}
			if gotMessage != tt.wantMessage {
				t.Fatalf("message = %q, want %q", gotMessage, tt.wantMessage)
			}
			if gotAuthByte != tt.wantAuthByte {
				t.Fatalf("authoritative = %d, want %d", gotAuthByte, tt.wantAuthByte)
			}
		})
	}
}

func TestPamAuthWrongPasswordHelpers(t *testing.T) {
	resp := &protocol.WinbinddResponse{}
	setPamAuthResponseData(resp, 0xC000006A, 7, "NT_STATUS_WRONG_PASSWORD", "When trying to update a password, this return status indicates that the value provided as the current password is not correct.")
	setPamAuthAuthoritative(resp, 1)

	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 0xC000006A {
		t.Fatalf("nt_status_code = 0x%08x, want 0xC000006A", got)
	}
	if got := protocol.ExtractString(resp.Data[4 : 4+protocol.FSTRING_LEN]); got != "NT_STATUS_WRONG_PASSWORD" {
		t.Fatalf("nt_status = %q, want %q", got, "NT_STATUS_WRONG_PASSWORD")
	}
	if got := binary.LittleEndian.Uint32(resp.Data[516:520]); got != 7 {
		t.Fatalf("pam_error = %d, want 7", got)
	}
	if got := resp.Data[804]; got != 1 {
		t.Fatalf("authoritative = %d, want 1", got)
	}

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "invalid credentials", err: fmt.Errorf("ldap error 49: invalid credentials"), want: true},
		{name: "ldap result code 49", err: fmt.Errorf("LDAP Result Code 49 \"Invalid Credentials\""), want: true},
		{name: "ad 52e", err: fmt.Errorf("AcceptSecurityContext error, data 52e, v2580"), want: true},
		{name: "other error", err: fmt.Errorf("backend unavailable"), want: false},
	} {
		if got := isWrongPasswordAuthError(tc.err); got != tc.want {
			t.Fatalf("isWrongPasswordAuthError(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "not found", err: fmt.Errorf("ldap error 32: object not found"), want: true},
		{name: "result code 32", err: fmt.Errorf("LDAP Result Code 32 \"No Such Object\""), want: true},
		{name: "no such user", err: fmt.Errorf("no such user in directory"), want: true},
		{name: "wrong password", err: fmt.Errorf("invalid credentials"), want: false},
	} {
		if got := isNoSuchUserAuthError(tc.err); got != tc.want {
			t.Fatalf("isNoSuchUserAuthError(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

type rejectingAuthClient struct {
	ldap.Client
	err   error
	calls int
}

func (client *rejectingAuthClient) Authenticate(_, _ string) error {
	client.calls++
	return client.err
}

func TestPamAuthFailureStatusAndSingleAttempt(t *testing.T) {
	for _, scenario := range []struct {
		name    string
		err     error
		status  string
		code    uint32
		pam     uint32
		version uint32
	}{
		{"wrong-password", fmt.Errorf("authentication failed: %w", goLDAP.NewError(goLDAP.LDAPResultInvalidCredentials, fmt.Errorf("invalid credentials"))), "NT_STATUS_WRONG_PASSWORD", 0xC000006A, 7, 0},
		{"TLS-unavailable", fmt.Errorf("authentication failed: failed to establish STARTTLS for auth bind"), "NT_STATUS_LOGON_FAILURE", 1, 1, 2},
		{"plaintext-refused", fmt.Errorf("authentication failed: password authentication requires verified TLS"), "NT_STATUS_LOGON_FAILURE", 1, 1, 2},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			client := &rejectingAuthClient{Client: newMockLDAPClient(nil, nil), err: scenario.err}
			handler := newTestHandlerWithLDAP(t, "EXAMPLE", "example.test", client)
			request := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_PAM_AUTH}
			protocol.SetString(request.Agent[40:], "alice")
			protocol.SetString(request.Data[:], "synthetic-secret")
			response, err := handler.HandleRequest(request)
			if err == nil || response == nil || client.calls != 1 {
				t.Fatalf("authentication failure must use one attempt: response=%v err=%v calls=%d", response, err, client.calls)
			}
			if response.Result != protocol.WINBINDD_ERROR || response.StructVersion != scenario.version || binary.LittleEndian.Uint32(response.Data[:4]) != scenario.code || binary.LittleEndian.Uint32(response.Data[516:520]) != scenario.pam || protocol.ExtractString(response.Data[4:260]) != scenario.status {
				t.Fatalf("authentication failure wire status changed for %s", scenario.name)
			}
		})
	}
}

func TestHandlePamAuthPopulatesKrb5AndInfoFields(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		UID:           1001,
		GID:           513,
		Gecos:         "User One, Example",
		HomeDirectory: "/fme/users/user01",
		Shell:         "/bin/bash",
		SID:           "S-1-5-21-647557796-3002075530-702996772-7507",
		DN:            "cn=user01,dc=eu,dc=example,dc=com",
	}

	handler := newTestHandlerWithLDAP(t, "LABD", "eu.example.com", newMockLDAPClient(user, nil))
	req := &protocol.WinbinddRequest{Cmd: protocol.WINBINDD_PAM_AUTH, UID: 0}
	protocol.SetString(req.Agent[:], "wbinfo")
	protocol.SetString(req.Agent[40:], "user01")
	protocol.SetString(req.Data[:], "secret")
	req.ExtraData = []byte("\x00\x00FILE\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(PAM_AUTH krb5) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(PAM_AUTH krb5) returned nil response")
	}

	if got := protocol.ExtractString(resp.Data[544 : 544+protocol.FSTRING_LEN]); got != "FILE:/tmp/krb5cc_0" {
		t.Fatalf("krb5ccname = %q, want %q", got, "FILE:/tmp/krb5cc_0")
	}
	if got := resp.Data[804]; got != 1 {
		t.Fatalf("authoritative = %d, want 1", got)
	}
	if got := binary.LittleEndian.Uint16(resp.Data[806:808]); got != 6 {
		t.Fatalf("validation_level = %d, want 6", got)
	}
	if got := protocol.ExtractString(resp.Data[920 : 920+protocol.FSTRING_LEN]); got == "" {
		t.Fatal("info3.dom_sid is empty, want non-empty")
	}
	if got := protocol.ExtractString(resp.Data[1176 : 1176+protocol.FSTRING_LEN]); got != "user01" {
		t.Fatalf("info3.user_name = %q, want %q", got, "user01")
	}
	if got := protocol.ExtractString(resp.Data[1432 : 1432+protocol.FSTRING_LEN]); got != "User One, Example" {
		t.Fatalf("info3.full_name = %q, want %q", got, "User One, Example")
	}
	if got := protocol.ExtractString(resp.Data[2200 : 2200+protocol.FSTRING_LEN]); got != "/fme/users/user01" {
		t.Fatalf("info3.home_dir = %q, want %q", got, "/fme/users/user01")
	}
	if got := protocol.ExtractString(resp.Data[2968 : 2968+protocol.FSTRING_LEN]); got == "" {
		t.Fatal("info3.logon_dom is empty, want non-empty")
	}
	if got := protocol.ExtractString(resp.Data[3224 : 3224+protocol.FSTRING_LEN]); got != "EU.EXAMPLE.COM" {
		t.Fatalf("info6.dns_domainname = %q, want %q", got, "EU.EXAMPLE.COM")
	}
	if got := protocol.ExtractString(resp.Data[3480 : 3480+protocol.FSTRING_LEN]); got != "user01@eu.example.com" {
		t.Fatalf("info6.principal_name = %q, want %q", got, "user01@eu.example.com")
	}
}
