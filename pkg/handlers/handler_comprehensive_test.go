package handlers

import (
	"encoding/binary"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// TestHandlerRequestTable tests multiple request types with table-driven tests
func TestHandlerRequestTable(t *testing.T) {
	handler := newTestHandler("EXAMPLE", "example.com")

	tests := []struct {
		name          string
		cmd           uint32
		wantResult    uint32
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
		t.Run("Protocol "+string(rune(ver)), func(t *testing.T) {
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
