package xcep

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const sampleXCEPResponse = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://www.w3.org/2005/08/addressing">
  <s:Body>
    <GetPoliciesResponse xmlns="http://schemas.microsoft.com/windows/pki/2009/01/enrollmentpolicy">
      <response>
        <policyID>{12345678-1234-1234-1234-1234567890AB}</policyID>
        <policyFriendlyName>Corp Policy</policyFriendlyName>
        <nextUpdateHours>8</nextUpdateHours>
        <policiesNotChanged>false</policiesNotChanged>
        <policies>
          <policy>
            <policyOIDReference>0</policyOIDReference>
            <cAs>
              <cAReference>0</cAReference>
            </cAs>
            <attributes>
              <commonName>WebServer</commonName>
              <policySchema>2</policySchema>
              <certificateValidity>
                <validityPeriodSeconds>63072000</validityPeriodSeconds>
                <renewalPeriodSeconds>3628800</renewalPeriodSeconds>
              </certificateValidity>
              <permission>
                <enroll>true</enroll>
                <autoEnroll>false</autoEnroll>
              </permission>
              <privateKeyAttributes>
                <minimalKeyLength>2048</minimalKeyLength>
                <algorithmOIDReference>1</algorithmOIDReference>
              </privateKeyAttributes>
              <revision>
                <majorRevision>100</majorRevision>
                <minorRevision>2</minorRevision>
              </revision>
              <enrollmentFlags>0</enrollmentFlags>
              <generalFlags>64</generalFlags>
              <privateKeyFlags>16</privateKeyFlags>
              <subjectNameFlags>1</subjectNameFlags>
            </attributes>
          </policy>
        </policies>
      </response>
      <cAs>
        <cA>
          <uris>
            <cAURI>
              <clientAuthentication>2</clientAuthentication>
              <uri>https://ca.example.com/SUBCA_CES_Kerberos/service.svc/CES</uri>
              <priority>1</priority>
              <renewalOnly>false</renewalOnly>
            </cAURI>
          </uris>
          <certificate>AQIDBA==</certificate>
          <enrollOnBehalfOfAllowed>false</enrollOnBehalfOfAllowed>
          <cAReferenceID>0</cAReferenceID>
          <enrollPermission>true</enrollPermission>
        </cA>
      </cAs>
      <oIDs>
        <oID>
          <value>1.3.6.1.4.1.311.21.8.1.16</value>
          <group>8</group>
          <oIDReferenceID>0</oIDReferenceID>
          <defaultName>Web Server</defaultName>
        </oID>
        <oID>
          <value>1.2.840.113549.1.1.1</value>
          <group>3</group>
          <oIDReferenceID>1</oIDReferenceID>
          <defaultName>RSA</defaultName>
        </oID>
      </oIDs>
    </GetPoliciesResponse>
  </s:Body>
</s:Envelope>`

func TestBuildAndParseGetPolicies(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/soap+xml") {
			t.Errorf("Content-Type = %q", ct)
		}
		w.Header().Set("Content-Type", "application/soap+xml; charset=utf-8")
		_, _ = w.Write([]byte(sampleXCEPResponse))
	}))
	defer srv.Close()

	if _, err := NewClient("http://ca.example.com/CEP", nil); err == nil {
		t.Fatal("expected NewClient to reject plaintext http:// endpoint")
	}
	if _, err := NewClient("https://user:pass@ca.example.com/CEP", nil); err == nil {
		t.Fatal("expected NewClient to reject endpoint with userinfo")
	}

	cli, err := NewClient(srv.URL, nil, WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	resp, err := cli.GetPolicies(context.Background(), GetPoliciesRequest{})
	if err != nil {
		t.Fatalf("GetPolicies: %v", err)
	}
	if resp.PolicyFriendlyName != "Corp Policy" || resp.NextUpdateHours != 8 {
		t.Fatalf("unexpected header: %+v", resp)
	}
	if len(resp.Policies) != 1 || resp.Policies[0].Attributes.CommonName != "WebServer" {
		t.Fatalf("unexpected policies: %+v", resp.Policies)
	}
	if len(resp.CAs) != 1 || len(resp.CAs[0].URIs) != 1 || resp.CAs[0].URIs[0].ClientAuthName() != "Kerberos" {
		t.Fatalf("unexpected CAs: %+v", resp.CAs)
	}
	der, err := resp.CAs[0].CertificateDER()
	if err != nil || len(der) != 4 {
		t.Fatalf("CertificateDER = (%x, %v), want 4 bytes", der, err)
	}
	oids := resp.OIDMap()
	if oids[0].Value != "1.3.6.1.4.1.311.21.8.1.16" {
		t.Fatalf("OIDMap[0] = %+v", oids[0])
	}
}

func TestParseSOAPFault(t *testing.T) {
	const faultXML = `<?xml version="1.0" encoding="utf-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">
  <s:Body>
    <s:Fault>
      <s:Code><s:Value>s:Sender</s:Value></s:Code>
      <s:Reason><s:Text xml:lang="en-US">Access denied</s:Text></s:Reason>
    </s:Fault>
  </s:Body>
</s:Envelope>`
	_, err := ParseGetPoliciesResponse([]byte(faultXML))
	if err == nil || !strings.Contains(err.Error(), "Access denied") {
		t.Fatalf("ParseGetPoliciesResponse(fault) = %v, want Access denied", err)
	}
}

func TestClientHardeningOptionsAndNilGuards(t *testing.T) {
	cli, err := NewClient("https://ca.example.com/CEP", nil,
		WithTLSConfig(&tls.Config{MinVersion: tls.VersionTLS10}), //nolint:gosec // Intentionally testing TLS 1.2 floor enforcement.
		WithTimeout(-time.Second),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	tr, ok := cli.httpClient.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("expected TLS 1.2+ floor, got %+v", tr.TLSClientConfig)
	}
	if cli.httpClient.Timeout != defaultTimeout {
		t.Fatalf("expected non-positive timeout to clamp to %s, got %s", defaultTimeout, cli.httpClient.Timeout)
	}

	var nilClient *Client
	if _, err := nilClient.GetPolicies(context.Background(), GetPoliciesRequest{}); err == nil {
		t.Fatal("expected error from nil Client.GetPolicies")
	}
	var nilResp *GetPoliciesResponse
	if nilResp.OIDMap() != nil || nilResp.CAMap() != nil {
		t.Fatal("expected nil maps from nil GetPoliciesResponse")
	}
}
