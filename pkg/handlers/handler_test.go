package handlers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	goLDAP "github.com/otuschhoff/ldap/v3"
)

const testProtocolVersion = 32

func fixtureExtraLength(t *testing.T, data []byte) uint32 {
	t.Helper()
	size := len(data)
	if size > protocol.WinbindMaxExtraData {
		t.Fatal("fixture extra data exceeds protocol limit")
		return 0
	}
	return uint32(size)
}

type authSpy struct {
	calls int
	err   error
}

type legacyReadFixture struct{ ldap.Client }

func (legacyReadFixture) GetUserByName(name string) (*ldap.UserInfo, error) {
	return &ldap.UserInfo{Username: name, UID: 40123, GID: 40124}, nil
}

func (legacyReadFixture) LookupSID(sid string) (string, int, error) {
	if sid != "S-1-5-21-5-7-6-500" {
		return "", 0, errors.New("SID not found")
	}
	return "longusername", 1, nil
}

func (source legacyReadFixture) GetUserBySID(sid string) (*ldap.UserInfo, error) {
	name, _, err := source.LookupSID(sid)
	if err != nil {
		return nil, err
	}
	return source.GetUserByName(name)
}

func (legacyReadFixture) LookupName(name string) (string, int, error) {
	if name != "longusername" {
		return "", 0, errors.New("name not found")
	}
	return "S-1-5-21-5-7-6-500", 1, nil
}

func TestNativeSIDAndNameFields(t *testing.T) {
	for _, version := range []int{31, 32, 33} {
		size := uint32(2136)
		if version == 31 {
			size = 2128
		}
		handler := NewHandlerWithLDAP(nil, nil, legacyReadFixture{}, "TEST", "test.invalid", version, nil)
		for _, name := range []string{"LOOKUPSID", "LOOKUPNAME", "GETPWSID"} {
			packet := make([]byte, size)
			binary.LittleEndian.PutUint32(packet, size)
			commands, _ := protocol.NativeCommands(version)
			for _, command := range commands {
				if command.Name == name {
					binary.LittleEndian.PutUint32(packet[4:], command.Wire)
				}
			}
			offset, _, _ := protocol.NativeRequestLayout(size)
			if name == "LOOKUPSID" || name == "GETPWSID" {
				copy(packet[offset:], "S-1-5-21-5-7-6-500")
			} else {
				copy(packet[offset:], "TEST")
				copy(packet[offset+256:], "longusername")
			}
			request, err := protocol.ParseRequest(packet)
			if err != nil {
				t.Fatal(err)
			}
			response, err := handler.HandleRequest(request)
			if err != nil || response.Result != protocol.WinbindResultOK {
				t.Fatalf("v%d %s: %+v %v", version, name, response, err)
			}
		}
	}
}

func TestNativePamCredentialFields(t *testing.T) {
	for _, size := range []uint32{2128, 2136} {
		packet := make([]byte, size)
		binary.LittleEndian.PutUint32(packet, size)
		dataOffset, _, _ := protocol.NativeRequestLayout(size)
		copy(packet[dataOffset:], "EXAMPLE\\longusername")
		copy(packet[dataOffset+256:], " leading and trailing ")
		request, err := protocol.ParseRequest(packet)
		if err != nil {
			t.Fatal(err)
		}
		if extractPamAuthUsername(request) != "EXAMPLE\\longusername" || extractPamAuthPassword(request) != " leading and trailing " {
			t.Fatalf("native credentials were truncated or trimmed for %d", size)
		}
	}
}

func (auth *authSpy) AuthenticateUser(string, string) error { auth.calls++; return auth.err }

func TestProductionHandlerRequiresOwners(t *testing.T) {
	if _, err := NewDomainHandler(nil, nil, &authSpy{}, "EXAMPLE", "example.com", 33, nil); err == nil {
		t.Fatal("production handler accepted a missing Domain")
	}
	legacy := newTestHandlerWithLDAP(t, "EXAMPLE", "example.com", nil)
	if _, err := NewDomainHandler(nil, legacy.domainObj, nil, "EXAMPLE", "example.com", 33, nil); err == nil {
		t.Fatal("production handler accepted a missing auth backend")
	}
	rejection := errors.New("synthetic credential rejection")
	auth := &authSpy{err: rejection}
	handler, err := NewDomainHandler(nil, legacy.domainObj, auth, "EXAMPLE", "example.com", 33, legacy.config)
	if err != nil {
		t.Fatal(err)
	}
	if handler.adClient != nil || handler.ldapClient != nil {
		t.Fatal("production handler retained a raw LDAP read backend")
	}
	backend, err := handler.backend()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := backend.handlerBackend.(domainBackend); !ok {
		t.Fatal("production reads do not use Domain")
	}
	if _, ok := any(backend).(AuthBackend); ok {
		t.Fatal("production read backend exposes authentication")
	}
	if err := handler.authenticateUser("alice", "synthetic"); !errors.Is(err, rejection) || auth.calls != 1 {
		t.Fatalf("auth rejection retried or replaced: err=%v calls=%d", err, auth.calls)
	}
	if _, err := handler.getDomainSID(); err != nil {
		t.Fatalf("Domain metadata read failed: %v", err)
	}
}

func TestAllUnsupportedNativeCommandsFailOnWire(t *testing.T) {
	for _, version := range []int{31, 32, 33} {
		handler := NewHandler(nil, nil, "TEST", "test.invalid", version, nil)
		commands, err := protocol.NativeCommands(version)
		if err != nil {
			t.Fatal(err)
		}
		size := uint32(2136)
		if version == 31 {
			size = 2128
		}
		for _, command := range commands {
			if command.Supported {
				continue
			}
			for _, extra := range [][]byte{nil, []byte("S-1-5-21-5-7-6-500\x00")} {
				response, err := handler.HandleRequest(&protocol.WinbinddRequest{Length: size, Cmd: command.Wire, ExtraData: extra})
				if err == nil || response == nil || response.Result != protocol.WinbindResultError {
					t.Fatalf("v%d %s reported success: %+v %v", version, command.Name, response, err)
				}
				wire, err := response.Serialize()
				if err != nil {
					t.Fatal(err)
				}
				if binary.LittleEndian.Uint32(wire[4:8]) != protocol.WinbindResultError {
					t.Fatalf("v%d %s wire success", version, command.Name)
				}
			}
		}
	}
}

func TestStandaloneLegacyReadBackendSelected(t *testing.T) {
	handler := NewHandlerWithLDAP(nil, nil, nil, "TEST", "test.invalid", 33, nil)
	handler.ldapClient = legacyReadFixture{}
	backend, err := handler.backend()
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := backend.handlerBackend.(legacyBackend); !ok {
		t.Fatalf("backend=%T", backend.handlerBackend)
	}
	if _, domainErr := backend.GetDomainSID(); domainErr == nil {
		t.Fatal("legacy metadata fabricated success")
	}
	user, err := handler.getUserByName("fixture")
	if err != nil || user.UID != 40123 {
		t.Fatalf("injected read=%+v %v", user, err)
	}
}

func TestStandaloneADReadBackendSelection(t *testing.T) {
	client := new(ldapclient.ADClient)
	h := NewHandlerWithLDAP(nil, nil, nil, "TEST", "test.invalid", 33, nil)
	h.adClient = client
	h.ldapClient = legacyReadFixture{}
	backend, err := h.backend()
	if err != nil {
		t.Fatal(err)
	}
	if backend.handlerBackend != client {
		t.Fatal("standalone AD reads did not retain the selected client")
	}
	if _, ok := any(backend).(AuthBackend); ok {
		t.Fatal("standalone AD read backend exposes authentication")
	}
}

func TestDomainGroupSIDListExcludesUserAndForeignAliases(t *testing.T) {
	user := "S-1-5-21-5-7-6-500"
	groups := domainGroupSIDList(user, []string{user, "S-1-5-21-5-7-6-513", "S-1-5-32-544", "S-1-5-21-3-6-5-513", "malformed"})
	if len(groups) != 1 || groups[0] != "S-1-5-21-5-7-6-513" {
		t.Fatalf("domain groups=%v", groups)
	}
}

func expectedNetbiosName(fallback string) string {
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		return fallback
	}
	if idx := strings.Index(hostname, "."); idx != -1 {
		hostname = hostname[:idx]
	}
	return strings.ToUpper(hostname)
}

// newTestHandler creates a handler for testing with default config
func newTestHandler(domain, dnsDomain string) *Handler {
	cfg := &config.Config{
		Domain: config.DomainConfig{
			DNSDomain:             dnsDomain,
			TrustDomainRescanMins: 60,
			DCRescanMins:          60,
			SiteRescanMins:        720,
		},
	}
	return NewHandler(nil, nil, domain, dnsDomain, testProtocolVersion, cfg)
}

// TestNewHandler tests creating a new handler
func TestNewHandler(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	if handler == nil {
		t.Fatal("NewHandler() returned nil")
	}

	if handler.domain != "TESTDOMAIN" {
		t.Errorf("handler.domain = %q, want %q", handler.domain, "TESTDOMAIN")
	}

	if handler.dnsDomain != "testdomain.local" {
		t.Errorf("handler.dnsDomain = %q, want %q", handler.dnsDomain, "testdomain.local")
	}
}

// TestHandleRequestPing tests handling WINBINDD_PING requests
func TestHandleRequestPing(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdPing,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(PING) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(PING) returned nil response")
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("PING response result = %d, want %d (WINBINDD_OK)", resp.Result, protocol.WinbindResultOK)
	}
}

func TestNativeUnsupportedCommandsNeverSucceed(t *testing.T) {
	for _, version := range []int{31, 32, 33} {
		handler := newTestHandler("EXAMPLE", "example.com")
		handler.protocolVersion = version
		for _, raw := range []uint32{14, 15, 17, 27, 28, 29, 30, 48} {
			response, err := handler.HandleRequest(&protocol.WinbinddRequest{Length: 2136, Cmd: raw})
			if err == nil || response == nil || response.Result != protocol.WinbindResultError {
				t.Fatalf("v%d unsupported raw%d succeeded: %+v %v", version, raw, response, err)
			}
		}
	}
	if response, err := newTestHandler("EXAMPLE", "example.com").HandleRequest(nil); err == nil || response == nil || response.Result != protocol.WinbindResultError {
		t.Fatal("nil request did not fail safely")
	}
}

// TestHandleRequestInterfaceVersion tests handling WINBINDD_INTERFACE_VERSION_OP requests
func TestHandleRequestInterfaceVersion(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdInterfaceVersion,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(INTERFACE_VERSION) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(INTERFACE_VERSION) returned nil response")
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("INTERFACE_VERSION response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	version := binary.LittleEndian.Uint32(resp.Data[0:4])
	if version != uint32(testProtocolVersion) {
		t.Errorf("INTERFACE_VERSION returned %d, want %d", version, testProtocolVersion)
	}
}

// TestHandleRequestDomainName tests handling WINBINDD_DOMAIN_NAME requests
func TestHandleRequestDomainName(t *testing.T) {
	expectedDomain := "TESTDOMAIN"
	handler := newTestHandler(expectedDomain, "testdomain.local")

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

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("DOMAIN_NAME response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	// Extract domain name from response
	domainStr := protocol.ExtractString(resp.Data[:])
	if domainStr != expectedDomain {
		t.Errorf("DOMAIN_NAME returned %q, want %q", domainStr, expectedDomain)
	}
}

// TestHandleRequestDomainInfo tests handling WINBINDD_DOMAIN_INFO requests
func TestHandleRequestDomainInfo(t *testing.T) {
	expectedDomain := "TESTDOMAIN"
	handler := newTestHandler(expectedDomain, "testdomain.local")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdDomainInfo,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(DOMAIN_INFO) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(DOMAIN_INFO) returned nil response")
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("DOMAIN_INFO response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	// Extract domain name from response
	domainStr := protocol.ExtractString(resp.Data[:protocol.WinbindFixedStringLen])
	if domainStr != expectedDomain {
		t.Errorf("DOMAIN_INFO name returned %q, want %q", domainStr, expectedDomain)
	}

	dnsDomain := protocol.ExtractString(resp.Data[protocol.WinbindFixedStringLen : 2*protocol.WinbindFixedStringLen])
	expectedDNS := strings.ToUpper("testdomain.local")
	if dnsDomain != expectedDNS {
		t.Errorf("DOMAIN_INFO dns domain returned %q, want %q", dnsDomain, expectedDNS)
	}

	sid := protocol.ExtractString(resp.Data[2*protocol.WinbindFixedStringLen : 3*protocol.WinbindFixedStringLen])
	if sid != "" {
		t.Errorf("DOMAIN_INFO sid returned %q, want empty", sid)
	}

	flagOffset := 3 * protocol.WinbindFixedStringLen
	if resp.Data[flagOffset] != 1 || resp.Data[flagOffset+1] != 1 || resp.Data[flagOffset+2] != 1 {
		t.Errorf("DOMAIN_INFO flags returned %v, want [1 1 1]", resp.Data[flagOffset:flagOffset+3])
	}
}

// TestHandleRequestNetbiosName tests handling WINBINDD_NETBIOS_NAME requests
func TestHandleRequestNetbiosName(t *testing.T) {
	expectedDomain := "TESTDOMAIN"
	handler := newTestHandler(expectedDomain, "testdomain.local")
	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdNetBIOSName,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(NETBIOS_NAME) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(NETBIOS_NAME) returned nil response")
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("NETBIOS_NAME response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	// Extract NetBIOS name from response
	netbiosStr := protocol.ExtractString(resp.Data[:])
	expected := expectedNetbiosName(expectedDomain)
	if netbiosStr != expected {
		t.Errorf("NETBIOS_NAME returned %q, want %q", netbiosStr, expected)
	}
}

func TestHandleRequestAllocateUIDCompat_UsesNetbiosStatsKey(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")
	handler.logCallStats = true

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdAllocateUID}
	copy(req.Agent[:], []byte("wbinfo\x00"))

	_, _ = handler.HandleRequest(req)

	if _, ok := handler.callStats[protocol.WinbindCmdNetBIOSName]; !ok {
		t.Fatalf("callStats missing key %d (WINBINDD_NETBIOS_NAME)", protocol.WinbindCmdNetBIOSName)
	}
	if _, ok := handler.callStats[protocol.WinbindCmdAllocateUID]; ok {
		t.Fatalf("callStats unexpectedly used key %d (WINBINDD_ALLOCATE_UID)", protocol.WinbindCmdAllocateUID)
	}
}

func TestHandleRequestAllocateUIDCompat_ReturnsNetbiosName(t *testing.T) {
	expectedDomain := "TESTDOMAIN"
	handler := newTestHandler(expectedDomain, "testdomain.local")

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdAllocateUID}
	copy(req.Agent[:], []byte("wbinfo\x00"))

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd43 NETBIOS_NAME compat) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd43 NETBIOS_NAME compat) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd43 NETBIOS_NAME compat result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd43 NETBIOS_NAME compat structVersion = %d, want 2", resp.StructVersion)
	}

	got := protocol.ExtractString(resp.Data[:])
	want := expectedNetbiosName(expectedDomain)
	if got != want {
		t.Fatalf("cmd43 NETBIOS_NAME compat returned %q, want %q", got, want)
	}
}

func TestHandleRequestAllocateUIDNonCompat_KeepsAllocateUIDStatsKey(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")
	handler.logCallStats = true

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdAllocateUID}
	copy(req.Agent[:], []byte("service-account\x00"))

	_, _ = handler.HandleRequest(req)

	if _, ok := handler.callStats[protocol.WinbindCmdAllocateUID]; !ok {
		t.Fatalf("callStats missing key %d (WINBINDD_ALLOCATE_UID)", protocol.WinbindCmdAllocateUID)
	}
}

// TestHandleRequestInfo tests handling WINBINDD_INFO requests
func TestHandleRequestInfo(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WinbindCmdInfo,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(INFO) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(INFO) returned nil response")
	}

	if resp.Result != protocol.WinbindResultOK {
		t.Errorf("INFO response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}

	if resp.Data[0] != byte('\\') {
		t.Errorf("INFO separator = %q, want %q", resp.Data[0], byte('\\'))
	}
	infoStr := protocol.ExtractString(resp.Data[1 : 1+protocol.WinbindFixedStringLen])
	if infoStr == "" {
		t.Error("INFO returned empty version string")
	}
	if !strings.HasPrefix(infoStr, "adbind-") {
		t.Errorf("INFO version string = %q, want prefix %q", infoStr, "adbind-")
	}
}

func TestListUsersCacheGetSet(t *testing.T) {
	h := newTestHandler("TESTDOMAIN", "testdomain.local")
	h.userListCache.ttl = time.Minute

	h.listUsersCacheSet([]byte("alice,bob"), 2)
	resp, ok := h.listUsersCacheGet()
	if !ok {
		t.Fatal("listUsersCacheGet() miss, want hit")
	}
	if got := string(resp.ExtraData); got != "alice,bob" {
		t.Fatalf("cached payload = %q, want %q", got, "alice,bob")
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 2 {
		t.Fatalf("cached count = %d, want 2", got)
	}
}

func TestListUsersCacheExpiry(t *testing.T) {
	h := newTestHandler("TESTDOMAIN", "testdomain.local")
	h.userListCache.ttl = 10 * time.Millisecond

	h.listUsersCacheSet([]byte("alice"), 1)
	h.userListCache.mu.Lock()
	h.userListCache.expiresAt = time.Now().Add(-time.Second)
	h.userListCache.mu.Unlock()

	if _, ok := h.listUsersCacheGet(); ok {
		t.Fatal("listUsersCacheGet() hit after expiry, want miss")
	}
}

func TestListGroupsCacheGetSet(t *testing.T) {
	h := newTestHandler("TESTDOMAIN", "testdomain.local")
	h.groupListCache.ttl = time.Minute

	h.listGroupsCacheSet([]byte("devs,ops"), 2)
	resp, ok := h.listGroupsCacheGet()
	if !ok {
		t.Fatal("listGroupsCacheGet() miss, want hit")
	}
	if got := string(resp.ExtraData); got != "devs,ops" {
		t.Fatalf("cached payload = %q, want %q", got, "devs,ops")
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 2 {
		t.Fatalf("cached count = %d, want 2", got)
	}
}

func TestListGroupsCacheExpiry(t *testing.T) {
	h := newTestHandler("TESTDOMAIN", "testdomain.local")
	h.groupListCache.ttl = 10 * time.Millisecond

	h.listGroupsCacheSet([]byte("devs"), 1)
	h.groupListCache.mu.Lock()
	h.groupListCache.expiresAt = time.Now().Add(-time.Second)
	h.groupListCache.mu.Unlock()

	if _, ok := h.listGroupsCacheGet(); ok {
		t.Fatal("listGroupsCacheGet() hit after expiry, want miss")
	}
}

func TestHandleRequestPingDCCompat31(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	domainObj, err := domain.New(nil, domain.Config{DNSDomain: "testdomain.local", KerberosKeytab: "test.keytab", KerberosPrincipal: "host/test@TESTDOMAIN.LOCAL"})
	if err != nil {
		t.Fatalf("domain.New() failed: %v", err)
	}
	domainObj.UpsertDomainDCs("testdomain.local", []domain.CachedDC{{Name: "dc1.testdomain.local", IP: "198.51.100.1"}})
	handler.SetDomainObject(domainObj)

	req := &protocol.WinbinddRequest{Cmd: 31}
	copy(req.Domain[:], "TESTDOMAIN")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd=31) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd=31) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd=31 response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := protocol.ExtractString(resp.ExtraData); got != "dc1.testdomain.local" {
		t.Fatalf("cmd=31 extra_data dc = %q, want %q", got, "dc1.testdomain.local")
	}
}

func TestHandleRequestPingCompat32(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{Cmd: 32}
	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd=32) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd=32) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd=32 response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != uint32(testProtocolVersion) {
		t.Fatalf("cmd=32 version = %d, want %d", got, testProtocolVersion)
	}
}

func TestHandleRequestInfoCompat33(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{Cmd: 33}
	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd=33) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd=33) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd=33 response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.Data[0] != byte('\\') {
		t.Fatalf("cmd=33 separator = %q, want %q", resp.Data[0], byte('\\'))
	}
}

// TestHandleRequestUnhandledCommand tests handling of unhandled commands
func TestHandleRequestUnhandledCommand(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{
		Cmd: 9999, // Invalid command
	}

	resp, err := handler.HandleRequest(req)
	if err == nil {
		t.Error("HandleRequest() should return error for unhandled command")
	}

	if resp == nil {
		t.Fatal("HandleRequest() returned nil response")
	}

	if resp.Result != protocol.WinbindResultError {
		t.Errorf("Unhandled command response result = %d, want %d (WINBINDD_ERROR)", resp.Result, protocol.WinbindResultError)
	}
}

func TestHandleRequestSetGrEnt(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdSetGroupEntries}
	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(SETGRENT) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(SETGRENT) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("SETGRENT response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
}

func TestHandleRequestCheckMachineAccount(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdCheckMachineAccount}
	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(CHECK_MACHACC) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(CHECK_MACHACC) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("CHECK_MACHACC response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
}

func TestHandleRequestCheckMachineAccountFailsWithoutBackends(t *testing.T) {
	handler := newTestHandler("TESTDOMAIN", "testdomain.local")

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdCheckMachineAccount}
	resp, err := handler.HandleRequest(req)
	if err == nil {
		t.Fatal("HandleRequest(CHECK_MACHACC) expected error without backend")
	}
	if resp == nil {
		t.Fatal("HandleRequest(CHECK_MACHACC) returned nil response")
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("CHECK_MACHACC response result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
}

func TestHandleRequestCmd23LookupRIDsFromData(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=eu,DC=example,DC=com",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	client := newMockLDAPClient(user, nil)
	handler := newTestHandlerWithLDAP(t, "LABD", "eu.example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdCheckMachineAccount}
	copy(req.Agent[40:], []byte("S-1-5-21-749-139-949\x00"))
	binary.LittleEndian.PutUint32(req.Data[:4], 7507)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd23 LOOKUPRIDS data) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd23 LOOKUPRIDS data) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd23 LOOKUPRIDS response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := protocol.ExtractString(resp.Data[:]); got != "LABD" {
		t.Fatalf("cmd23 LOOKUPRIDS domain = %q, want %q", got, "LABD")
	}
	if got := string(resp.ExtraData); got != "1 user01\n\x00" {
		t.Fatalf("cmd23 LOOKUPRIDS extra_data = %q, want %q", got, "1 user01\\n\\x00")
	}
	wantTail := []byte{0xe0, 0xbc, 0x5c, 0x90, 0xef, 0x55, 0x00, 0x00}
	if got := append([]byte(nil), resp.Data[3992:4000]...); !bytes.Equal(got, wantTail) {
		t.Fatalf("cmd23 LOOKUPRIDS data tail = %v, want %v", got, wantTail)
	}
}

func TestHandleRequestCmd23LookupRIDsFromExtraData(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=eu,DC=example,DC=com",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	client := newMockLDAPClient(user, nil)
	handler := newTestHandlerWithLDAP(t, "LABD", "eu.example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdCheckMachineAccount}
	copy(req.Agent[40:], []byte("S-1-5-21-749-139-949\x00"))
	req.ExtraData = []byte("7507\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd23 LOOKUPRIDS extra_data) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd23 LOOKUPRIDS extra_data) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd23 LOOKUPRIDS response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := protocol.ExtractString(resp.Data[:]); got != "LABD" {
		t.Fatalf("cmd23 LOOKUPRIDS domain = %q, want %q", got, "LABD")
	}
	if got := string(resp.ExtraData); got != "1 user01\n\x00" {
		t.Fatalf("cmd23 LOOKUPRIDS extra_data = %q, want %q", got, "1 user01\\n\\x00")
	}
}

func TestHandleRequestCmd23LookupRIDsUserAndGroup(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=eu,DC=example,DC=com",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	group := &ldap.GroupInfo{
		Name:    "devops",
		SID:     "S-1-5-21-749-139-949-8888",
		GID:     2001,
		DN:      "CN=devops,CN=Users,DC=eu,DC=example,DC=com",
		Members: []string{"user01"},
	}

	client := newMockLDAPClient(user, group)
	handler := newTestHandlerWithLDAP(t, "LABD", "eu.example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdCheckMachineAccount}
	copy(req.Agent[40:], []byte("S-1-5-21-749-139-949\x00"))
	req.ExtraData = []byte("7507\n8888\n\x00")
	req.ExtraLen = fixtureExtraLength(t, req.ExtraData)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd23 LOOKUPRIDS user/group) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd23 LOOKUPRIDS user/group) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd23 LOOKUPRIDS user/group response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := protocol.ExtractString(resp.Data[:]); got != "LABD" {
		t.Fatalf("cmd23 LOOKUPRIDS user/group domain = %q, want %q", got, "LABD")
	}
	if got := string(resp.ExtraData); got != "1 user01\n2 devops\n\x00" {
		t.Fatalf("cmd23 LOOKUPRIDS user/group extra_data = %q, want %q", got, "1 user01\\n2 devops\\n\\x00")
	}
}

func TestHandleRequestCmd23LookupRIDsNotFoundMatchesCompatShape(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "user01",
		SID:           "S-1-5-21-749-139-949-7507",
		UID:           1001,
		GID:           1001,
		DN:            "CN=User01,CN=Users,DC=eu,DC=example,DC=com",
		HomeDirectory: "/home/user01",
		Shell:         "/bin/bash",
		Gecos:         "User01",
	}
	client := newMockLDAPClient(user, nil)
	handler := newTestHandlerWithLDAP(t, "LABD", "eu.example.com", client)

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdCheckMachineAccount}
	copy(req.Agent[40:], []byte("S-1-5-21-749-139-949\x00"))
	binary.LittleEndian.PutUint32(req.Data[:4], 12749) // unresolved RID

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd23 LOOKUPRIDS not found) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd23 LOOKUPRIDS not found) returned nil response")
	}
	if resp.StructVersion != 2 {
		t.Fatalf("cmd23 LOOKUPRIDS not found structVersion = %d, want 2", resp.StructVersion)
	}
	if resp.WireLengthOverride != 0 {
		t.Fatalf("cmd23 LOOKUPRIDS not found wire length override = %d, want 0", resp.WireLengthOverride)
	}
	if got := string(resp.ExtraData); got != "8 (null)\n\x00" {
		t.Fatalf("cmd23 LOOKUPRIDS not found extra_data = %q, want %q", got, "8 (null)\\n\\x00")
	}
	wantTail := []byte{0xf0, 0x0f, 0xc8, 0xa8, 0x8d, 0x55, 0x00, 0x00}
	if got := append([]byte(nil), resp.Data[3992:4000]...); !bytes.Equal(got, wantTail) {
		t.Fatalf("cmd23 LOOKUPRIDS not found data tail = %v, want %v", got, wantTail)
	}

	serialized, serr := resp.Serialize()
	if serr != nil {
		t.Fatalf("Serialize(cmd23 LOOKUPRIDS not found) error: %v", serr)
	}
	if got := binary.LittleEndian.Uint32(serialized[0:4]); got != 4018 {
		t.Fatalf("cmd23 LOOKUPRIDS not found serialized header length = %d, want 4018", got)
	}
	if got := len(serialized); got != 4018 {
		t.Fatalf("cmd23 LOOKUPRIDS not found serialized byte length = %d, want 4018", got)
	}
}

func TestHandleRequestLookupNameCompatParsesUser40(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "alice",
		SID:           "S-1-5-21-749-139-949-1001",
		UID:           1001,
		GID:           1001,
		DN:            "CN=Alice,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		Gecos:         "Alice",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: 22}
	copy(req.Agent[:], "wbinfo")
	copy(req.Agent[40:], "TESTDOMAIN\\alice")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(LOOKUPNAME compat) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(LOOKUPNAME compat) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("LOOKUPNAME compat response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("LOOKUPNAME compat structVersion = %d, want 2", resp.StructVersion)
	}

	gotSID := protocol.ExtractString(resp.Data[0:256])
	if gotSID != user.SID {
		t.Fatalf("LOOKUPNAME compat SID = %q, want %q", gotSID, user.SID)
	}
	if gotType := binary.LittleEndian.Uint32(resp.Data[256:260]); gotType != 1 {
		t.Fatalf("LOOKUPNAME compat account type = %d, want 1", gotType)
	}
}

func TestHandleRequestCmd13Proto31AuthShapeRoutesToPamAuth(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "alice",
		SID:           "S-1-5-21-749-139-949-1001",
		UID:           1001,
		GID:           1001,
		DN:            "CN=Alice,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		Gecos:         "Alice",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))
	handler.protocolVersion = 31

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdLookupName}
	protocol.SetString(req.Agent[:], "wbinfo")
	protocol.SetString(req.Agent[40:], "alice")
	protocol.SetString(req.Data[:], "secret")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd13 proto31 auth-shape) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd13 proto31 auth-shape) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd13 proto31 auth-shape result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := protocol.ExtractString(resp.Data[4 : 4+protocol.WinbindFixedStringLen]); got != "NT_STATUS_OK" {
		t.Fatalf("cmd13 proto31 auth-shape nt_status = %q, want %q", got, "NT_STATUS_OK")
	}
	if got := protocol.ExtractString(resp.Data[0:256]); got == user.SID {
		t.Fatalf("cmd13 proto31 auth-shape was handled as LOOKUPNAME, got SID %q", got)
	}
}

func TestHandleRequestCmd13Proto32AuthShapeStaysLookupName(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "alice",
		SID:           "S-1-5-21-749-139-949-1001",
		UID:           1001,
		GID:           1001,
		DN:            "CN=Alice,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		Gecos:         "Alice",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdLookupName}
	protocol.SetString(req.Agent[:], "wbinfo")
	protocol.SetString(req.Agent[40:], "alice")
	protocol.SetString(req.Data[:], "secret")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd13 proto32 auth-shape) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd13 proto32 auth-shape) returned nil response")
	}
	if got := protocol.ExtractString(resp.Data[0:256]); got != user.SID {
		t.Fatalf("cmd13 proto32 auth-shape SID = %q, want %q", got, user.SID)
	}
	if got := protocol.ExtractString(resp.Data[4 : 4+protocol.WinbindFixedStringLen]); got == "NT_STATUS_OK" {
		t.Fatalf("cmd13 proto32 auth-shape unexpectedly routed to PAM_AUTH")
	}
}

func TestHandleRequestCmd9Proto31MapsToGetPwEnt(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "alice",
		SID:           "S-1-5-21-749-139-949-1001",
		UID:           1001,
		GID:           1001,
		DN:            "CN=Alice,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		Gecos:         "Alice",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))
	handler.protocolVersion = 31

	req := &protocol.WinbinddRequest{Cmd: 9}
	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd9 proto31) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd9 proto31) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd9 proto31 result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := binary.LittleEndian.Uint32(resp.Data[0:4]); got != 1 {
		t.Fatalf("cmd9 proto31 user count = %d, want 1", got)
	}
}

func TestHandleRequestCmd13Proto31LookupNameShapeRoutesToPamAuth(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "alice",
		SID:           "S-1-5-21-749-139-949-1001",
		UID:           1001,
		GID:           1001,
		DN:            "CN=Alice,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		Gecos:         "Alice",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))
	handler.protocolVersion = 31

	req := &protocol.WinbinddRequest{Cmd: protocol.WinbindCmdLookupName}
	protocol.SetString(req.Agent[:], "wbinfo")
	protocol.SetString(req.Agent[40:], "alice")
	protocol.SetString(req.Data[:], "secret")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(cmd13 proto31 lookup-shape) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(cmd13 proto31 lookup-shape) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("cmd13 proto31 lookup-shape result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if got := protocol.ExtractString(resp.Data[4 : 4+protocol.WinbindFixedStringLen]); got != "NT_STATUS_OK" {
		t.Fatalf("cmd13 proto31 lookup-shape nt_status = %q, want %q", got, "NT_STATUS_OK")
	}
	if got := protocol.ExtractString(resp.Data[0:256]); got == user.SID {
		t.Fatalf("cmd13 proto31 lookup-shape was handled as LOOKUPNAME, got SID %q", got)
	}
}

func TestHandleRequestLookupNameCompatParsesGroup40(t *testing.T) {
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
	handler := newTestHandlerWithLDAP(t, "LABD", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: 22}
	copy(req.Agent[:], "wbinfo")
	copy(req.Agent[40:], "LABD")
	copy(req.AgentExtra[40:], "user01")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(LOOKUPNAME compat group40) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(LOOKUPNAME compat group40) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("LOOKUPNAME compat group40 response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("LOOKUPNAME compat group40 structVersion = %d, want 2", resp.StructVersion)
	}

	gotSID := protocol.ExtractString(resp.Data[0:256])
	if gotSID != user.SID {
		t.Fatalf("LOOKUPNAME compat group40 SID = %q, want %q", gotSID, user.SID)
	}
	if gotType := binary.LittleEndian.Uint32(resp.Data[256:260]); gotType != 1 {
		t.Fatalf("LOOKUPNAME compat group40 account type = %d, want 1", gotType)
	}
}

func TestHandleRequestLookupNameIgnoresNSSWinbindCallerTag(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "alice",
		SID:           "S-1-5-21-749-139-949-1001",
		UID:           1001,
		GID:           1001,
		DN:            "CN=Alice,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		Gecos:         "Alice",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: compatWinbinddLookupName}
	copy(req.Agent[:], "nss_winbind")
	copy(req.Data[:], "alice")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(LOOKUPNAME caller-tag user field) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(LOOKUPNAME caller-tag user field) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("LOOKUPNAME caller-tag user field result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if gotSID := protocol.ExtractString(resp.Data[0:256]); gotSID != user.SID {
		t.Fatalf("LOOKUPNAME caller-tag user field SID = %q, want %q", gotSID, user.SID)
	}
}

func TestGetLookupNameNotFoundResponseUsesSambaShape(t *testing.T) {
	resp := getLookupNameNotFoundResponse()
	if resp == nil {
		t.Fatal("getLookupNameNotFoundResponse() returned nil response")
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("LOOKUPNAME not-found response result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
	if resp.StructVersion != 0 {
		t.Fatalf("LOOKUPNAME not-found structVersion = %d, want 0", resp.StructVersion)
	}
	if gotSID := protocol.ExtractString(resp.Data[0:256]); gotSID != "" {
		t.Fatalf("LOOKUPNAME not-found SID = %q, want empty", gotSID)
	}
	if gotType := resp.Data[256]; gotType != 0 {
		t.Fatalf("LOOKUPNAME not-found account type = %d, want 0", gotType)
	}
}

func TestHandleRequestLookupSidCompat(t *testing.T) {
	user := &ldap.UserInfo{
		Username:      "alice",
		SID:           "S-1-5-21-749-139-949-1001",
		UID:           1001,
		GID:           1001,
		DN:            "CN=Alice,CN=Users,DC=testdomain,DC=local",
		HomeDirectory: "/home/alice",
		Shell:         "/bin/bash",
		Gecos:         "Alice",
	}
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(user, nil))

	req := &protocol.WinbinddRequest{Cmd: 21}
	copy(req.Agent[40:], user.SID)

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(LOOKUPSID compat) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(LOOKUPSID compat) returned nil response")
	}
	if resp.Result != protocol.WinbindResultOK {
		t.Fatalf("LOOKUPSID compat response result = %d, want %d", resp.Result, protocol.WinbindResultOK)
	}
	if resp.StructVersion != 2 {
		t.Fatalf("LOOKUPSID compat structVersion = %d, want 2", resp.StructVersion)
	}

	expectedDomain := handler.lookupRIDsDomainName()
	gotDomain := protocol.ExtractString(resp.Data[0:256])
	if gotDomain != expectedDomain {
		t.Fatalf("LOOKUPSID compat domain = %q, want %q", gotDomain, expectedDomain)
	}
	gotName := protocol.ExtractString(resp.Data[256:512])
	if gotName != user.Username {
		t.Fatalf("LOOKUPSID compat name = %q, want %q", gotName, user.Username)
	}
	if gotType := binary.LittleEndian.Uint32(resp.Data[512:516]); gotType != 1 {
		t.Fatalf("LOOKUPSID compat account type = %d, want 1", gotType)
	}
}

func TestGetLookupSidNotFoundResponseUsesSambaShape(t *testing.T) {
	resp := getLookupSidNotFoundResponse()
	if resp == nil {
		t.Fatal("getLookupSidNotFoundResponse() returned nil response")
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("LOOKUPSID not-found response result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
	if resp.StructVersion != 0 {
		t.Fatalf("LOOKUPSID not-found structVersion = %d, want 0", resp.StructVersion)
	}
	if gotDomain := protocol.ExtractString(resp.Data[0:256]); gotDomain != "" {
		t.Fatalf("LOOKUPSID not-found domain = %q, want empty", gotDomain)
	}
	if gotName := protocol.ExtractString(resp.Data[256:512]); gotName != "" {
		t.Fatalf("LOOKUPSID not-found name = %q, want empty", gotName)
	}
	if gotType := binary.LittleEndian.Uint32(resp.Data[512:516]); gotType != 0 {
		t.Fatalf("LOOKUPSID not-found account type = %d, want 0", gotType)
	}
}

func TestHandleRequestLookupSidCompatNotFoundUsesSambaShape(t *testing.T) {
	handler := newTestHandlerWithLDAP(t, "TESTDOMAIN", "testdomain.local", newMockLDAPClient(nil, nil))

	req := &protocol.WinbinddRequest{Cmd: 21}
	copy(req.Agent[40:], "-647557796-3002075530-702996772-12749")

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Fatalf("HandleRequest(LOOKUPSID compat not found) returned error: %v", err)
	}
	if resp == nil {
		t.Fatal("HandleRequest(LOOKUPSID compat not found) returned nil response")
	}
	if resp.Result != protocol.WinbindResultError {
		t.Fatalf("LOOKUPSID compat not-found response result = %d, want %d", resp.Result, protocol.WinbindResultError)
	}
	if resp.StructVersion != 0 {
		t.Fatalf("LOOKUPSID compat not-found structVersion = %d, want 0", resp.StructVersion)
	}
	if gotDomain := protocol.ExtractString(resp.Data[0:256]); gotDomain != "" {
		t.Fatalf("LOOKUPSID compat not-found domain = %q, want empty", gotDomain)
	}
	if gotName := protocol.ExtractString(resp.Data[256:512]); gotName != "" {
		t.Fatalf("LOOKUPSID compat not-found name = %q, want empty", gotName)
	}
	if gotType := binary.LittleEndian.Uint32(resp.Data[512:516]); gotType != 0 {
		t.Fatalf("LOOKUPSID compat not-found account type = %d, want 0", gotType)
	}
}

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
