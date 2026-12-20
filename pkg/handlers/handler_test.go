package handlers

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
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
