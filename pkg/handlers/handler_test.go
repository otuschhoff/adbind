package handlers

import (
	"testing"

	"github.com/quark/adbind/pkg/protocol"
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

	// Extract version string from response
	versionStr := protocol.ExtractString(resp.Data[:])
	if versionStr != "32" {
		t.Errorf("INTERFACE_VERSION returned %q, want %q", versionStr, "32")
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
	if netbiosStr != expectedDomain {
		t.Errorf("NETBIOS_NAME returned %q, want %q", netbiosStr, expectedDomain)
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

	// Extract info string from response
	infoStr := protocol.ExtractString(resp.Data[:])
	if infoStr == "" {
		t.Error("INFO returned empty string")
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

	versionStr := protocol.ExtractString(resp.Data[:])
	if versionStr != "33" {
		t.Errorf("handleInterfaceVersion() version = %q, want %q", versionStr, "33")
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
