package handlers

import (
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

const testProtocolVersion = 32

// TestNewHandler tests creating a new handler
func TestNewHandler(t *testing.T) {
	handler := NewHandler(nil, "TESTDOMAIN", "testdomain.local", testProtocolVersion)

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
	handler := NewHandler(nil, "TESTDOMAIN", "testdomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_PING,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(PING) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(PING) returned nil response")
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("PING response result = %d, want %d (WINBINDD_OK)", resp.Result, protocol.WINBINDD_OK)
	}
}

// TestHandleRequestInterfaceVersion tests handling WINBINDD_INTERFACE_VERSION_OP requests
func TestHandleRequestInterfaceVersion(t *testing.T) {
	handler := NewHandler(nil, "TESTDOMAIN", "testdomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_INTERFACE_VERSION_OP,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(INTERFACE_VERSION) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(INTERFACE_VERSION) returned nil response")
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("INTERFACE_VERSION response result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	version := binary.LittleEndian.Uint32(resp.Data[0:4])
	if version != uint32(testProtocolVersion) {
		t.Errorf("INTERFACE_VERSION returned %d, want %d", version, testProtocolVersion)
	}
}

// TestHandleRequestDomainName tests handling WINBINDD_DOMAIN_NAME requests
func TestHandleRequestDomainName(t *testing.T) {
	expectedDomain := "TESTDOMAIN"
	handler := NewHandler(nil, expectedDomain, "testdomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_DOMAIN_NAME,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(DOMAIN_NAME) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(DOMAIN_NAME) returned nil response")
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("DOMAIN_NAME response result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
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
	handler := NewHandler(nil, expectedDomain, "testdomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_DOMAIN_INFO,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(DOMAIN_INFO) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(DOMAIN_INFO) returned nil response")
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("DOMAIN_INFO response result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	// Extract domain name from response
	domainStr := protocol.ExtractString(resp.Data[:protocol.FSTRING_LEN])
	if domainStr != expectedDomain {
		t.Errorf("DOMAIN_INFO name returned %q, want %q", domainStr, expectedDomain)
	}

	dnsDomain := protocol.ExtractString(resp.Data[protocol.FSTRING_LEN : 2*protocol.FSTRING_LEN])
	if dnsDomain != "testdomain.local" {
		t.Errorf("DOMAIN_INFO dns domain returned %q, want %q", dnsDomain, "testdomain.local")
	}

	sid := protocol.ExtractString(resp.Data[2*protocol.FSTRING_LEN : 3*protocol.FSTRING_LEN])
	if sid != "" {
		t.Errorf("DOMAIN_INFO sid returned %q, want empty", sid)
	}

	flagOffset := 3 * protocol.FSTRING_LEN
	if resp.Data[flagOffset] != 1 || resp.Data[flagOffset+1] != 1 || resp.Data[flagOffset+2] != 1 {
		t.Errorf("DOMAIN_INFO flags returned %v, want [1 1 1]", resp.Data[flagOffset:flagOffset+3])
	}
}

// TestHandleRequestNetbiosName tests handling WINBINDD_NETBIOS_NAME requests
func TestHandleRequestNetbiosName(t *testing.T) {
	expectedDomain := "TESTDOMAIN"
	handler := NewHandler(nil, expectedDomain, "testdomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_NETBIOS_NAME,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(NETBIOS_NAME) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(NETBIOS_NAME) returned nil response")
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("NETBIOS_NAME response result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	// Extract NetBIOS name from response
	netbiosStr := protocol.ExtractString(resp.Data[:])
	expected := expectedDomain
	if hostname, err := os.Hostname(); err == nil && hostname != "" {
		expected = strings.ToUpper(hostname)
	}
	if netbiosStr != expected {
		t.Errorf("NETBIOS_NAME returned %q, want %q", netbiosStr, expected)
	}
}

// TestHandleRequestInfo tests handling WINBINDD_INFO requests
func TestHandleRequestInfo(t *testing.T) {
	handler := NewHandler(nil, "TESTDOMAIN", "testdomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_INFO,
	}

	resp, err := handler.HandleRequest(req)
	if err != nil {
		t.Errorf("HandleRequest(INFO) returned error: %v", err)
	}

	if resp == nil {
		t.Fatal("HandleRequest(INFO) returned nil response")
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("INFO response result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	if resp.Data[0] != byte('\\') {
		t.Errorf("INFO separator = %q, want %q", resp.Data[0], byte('\\'))
	}
	infoStr := protocol.ExtractString(resp.Data[1 : 1+protocol.FSTRING_LEN])
	if infoStr == "" {
		t.Error("INFO returned empty version string")
	}
}

// TestHandleRequestUnhandledCommand tests handling of unhandled commands
func TestHandleRequestUnhandledCommand(t *testing.T) {
	handler := NewHandler(nil, "TESTDOMAIN", "testdomain.local", testProtocolVersion)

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

	if resp.Result != protocol.WINBINDD_ERROR {
		t.Errorf("Unhandled command response result = %d, want %d (WINBINDD_ERROR)", resp.Result, protocol.WINBINDD_ERROR)
	}
}

// TestHandleInterfaceVersion tests the handleInterfaceVersion method directly
func TestHandleInterfaceVersion(t *testing.T) {
	handler := NewHandler(nil, "TESTDOMAIN", "testdomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{}

	resp, err := handler.handleInterfaceVersion(req)
	if err != nil {
		t.Errorf("handleInterfaceVersion() returned error: %v", err)
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("handleInterfaceVersion() result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	version := binary.LittleEndian.Uint32(resp.Data[0:4])
	if version != uint32(testProtocolVersion) {
		t.Errorf("handleInterfaceVersion() version = %d, want %d", version, testProtocolVersion)
	}
}

// TestHandlePing tests the handlePing method directly
func TestHandlePing(t *testing.T) {
	handler := NewHandler(nil, "TESTDOMAIN", "testdomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{}

	resp, err := handler.handlePing(req)
	if err != nil {
		t.Errorf("handlePing() returned error: %v", err)
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("handlePing() result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}
}

// TestHandleDomainName tests the handleDomainName method directly
func TestHandleDomainName(t *testing.T) {
	expectedDomain := "MYDOMAIN"
	handler := NewHandler(nil, expectedDomain, "mydomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{}

	resp, err := handler.handleDomainName(req)
	if err != nil {
		t.Errorf("handleDomainName() returned error: %v", err)
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("handleDomainName() result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	domainStr := protocol.ExtractString(resp.Data[:])
	if domainStr != expectedDomain {
		t.Errorf("handleDomainName() domain = %q, want %q", domainStr, expectedDomain)
	}
}

// TestHandleNetbiosName tests the handleNetbiosName method directly
func TestHandleNetbiosName(t *testing.T) {
	expectedDomain := "MYDOMAIN"
	handler := NewHandler(nil, expectedDomain, "mydomain.local", testProtocolVersion)

	req := &protocol.WinbinddRequest{}

	resp, err := handler.handleNetbiosName(req)
	if err != nil {
		t.Errorf("handleNetbiosName() returned error: %v", err)
	}

	if resp.Result != protocol.WINBINDD_OK {
		t.Errorf("handleNetbiosName() result = %d, want %d", resp.Result, protocol.WINBINDD_OK)
	}

	netbiosStr := protocol.ExtractString(resp.Data[:])
	if netbiosStr != expectedDomain {
		t.Errorf("handleNetbiosName() netbios = %q, want %q", netbiosStr, expectedDomain)
	}
}

// TestHandleDomainNameWithADClient tests that WINBINDD_DOMAIN_NAME returns the netbios name from AD
func TestHandleDomainNameWithADClient(t *testing.T) {
	expectedNetbios := "ADNETBIOS"
	
	// Create a handler directly with netbios name cached to simulate successful AD fetch
	handler := NewHandler(nil, "FALLBACK", "testdomain.local", testProtocolVersion)
	// Simulate successful AD fetch by setting the cache
	handler.netbiosNameCache = expectedNetbios
	handler.netbiosNameFetched = true

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_DOMAIN_NAME,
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
		t.Errorf("DOMAIN_NAME returned %q, want %q (from cache)", domainStr, expectedNetbios)
	}
}

// TestHandleDomainNameFallback tests fallback to configured domain when AD fetch fails
func TestHandleDomainNameFallback(t *testing.T) {
	expectedFallback := "FALLBACK"
	
	// Create a handler with error state to simulate AD fetch failure
	handler := NewHandler(nil, expectedFallback, "testdomain.local", testProtocolVersion)
	// Simulate failed AD fetch
	handler.netbiosNameFetched = true
	handler.netbiosNameErr = os.ErrPermission

	req := &protocol.WinbinddRequest{
		Cmd: protocol.WINBINDD_DOMAIN_NAME,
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
