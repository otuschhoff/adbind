package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
)

func TestParseRequesterComputerSAM(t *testing.T) {
	t.Parallel()

	tests := []struct {
		raw        string
		wantDomain string
		wantSAM    string
		wantOK     bool
	}{
		{raw: `CORP\APP01$`, wantDomain: "CORP", wantSAM: "APP01$", wantOK: true},
		{raw: "app01$@CORP.EXAMPLE.COM", wantDomain: "CORP.EXAMPLE.COM", wantSAM: "app01$", wantOK: true},
		{raw: "APP01$", wantDomain: "", wantSAM: "APP01$", wantOK: true},
		{raw: `CORP\jdoe`, wantOK: false},
		{raw: "jdoe@corp.example.com", wantOK: false},
		{raw: `CORP\$`, wantOK: false},
		{raw: "", wantOK: false},
	}
	for _, tc := range tests {
		dom, sam, ok := ParseRequesterComputerSAM(tc.raw)
		if ok != tc.wantOK || dom != tc.wantDomain || sam != tc.wantSAM {
			t.Errorf("ParseRequesterComputerSAM(%q) = (%q, %q, %v), want (%q, %q, %v)",
				tc.raw, dom, sam, ok, tc.wantDomain, tc.wantSAM, tc.wantOK)
		}
	}
}

func TestExtractAllowedFQDNs(t *testing.T) {
	t.Parallel()

	info := ComputerSPNInfo{
		SAMAccountName: "CORP1-APP01$",
		DNSHostName:    "corp1-app01.corp.example.com.",
		AdditionalDNSHostNames: []string{
			"extra.corp.example.com",
		},
		ServicePrincipalNames: []string{
			"HOST/corp1-app01",
			"HOST/corp1-app01.corp.example.com",
			"HTTP/gitlab.corp.example.com",
			"HTTP/portal.corp.example.com:8443",
			"POSTGRES/db.corp.example.com:5432/prod",
			"HTTP/*.corp.example.com",                // wildcard must be rejected
			"HTTP/corp.example.com",                  // bare apex must be rejected
			"HTTP/localhost",                         // localhost must be rejected
			"HTTP/accenon.eu",                        // outside allowed domain
			"HTTP/203.0.113.44",                      // IP literal must be rejected
			"RESTRICTEDKRBHOST/bad.corp.example.com", // service class not whitelisted
		},
		Enabled: true,
	}

	got := ExtractAllowedFQDNs(info, SPNSANPolicy{
		AllowedDomains:                []string{"corp.example.com"},
		IncludeAdditionalDNSHostNames: false,
	})
	want := []string{
		"corp1-app01.corp.example.com",
		"db.corp.example.com",
		"gitlab.corp.example.com",
		"portal.corp.example.com",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("ExtractAllowedFQDNs() = %v, want %v", got, want)
	}

	gotWithExtra := ExtractAllowedFQDNs(info, SPNSANPolicy{
		AllowedDomains:                []string{"corp.example.com"},
		IncludeAdditionalDNSHostNames: true,
	})
	wantWithExtra := append(slices.Clone(want), "extra.corp.example.com")
	slices.Sort(wantWithExtra)
	if !slices.Equal(gotWithExtra, wantWithExtra) {
		t.Fatalf("ExtractAllowedFQDNs(includeExtra) = %v, want %v", gotWithExtra, wantWithExtra)
	}
}

func mustMakeTestCSR(t *testing.T, tmpl *x509.CertificateRequest) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("create test CSR: %v", err)
	}
	return der
}

func TestValidatePendingRequest_Valid(t *testing.T) {
	t.Parallel()

	csrDER := mustMakeTestCSR(t, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "corp1-app01.corp.example.com"},
		DNSNames: []string{"corp1-app01.corp.example.com", "gitlab.corp.example.com"},
	})

	res, err := ValidatePendingRequest(csrDER, "CertificateTemplate:CORP-Linux-SPN-TLS\n", CSRValidationPolicy{
		AllowedDNSNames:          []string{"corp1-app01.corp.example.com", "gitlab.corp.example.com"},
		RequireCNInAllowed:       true,
		DenyRequestAttributesSAN: true,
		AllowServerAuthEKUOnly:   true,
	})
	if err != nil {
		t.Fatalf("expected valid CSR, got error: %v", err)
	}
	if res.SubjectCN != "corp1-app01.corp.example.com" {
		t.Errorf("SubjectCN = %q, want corp1-app01.corp.example.com", res.SubjectCN)
	}
	wantSANs := []string{"corp1-app01.corp.example.com", "gitlab.corp.example.com"}
	if !slices.Equal(res.DNSNames, wantSANs) {
		t.Errorf("DNSNames = %v, want %v", res.DNSNames, wantSANs)
	}
}

func TestValidatePendingRequest_Rejections(t *testing.T) {
	t.Parallel()

	allowed := []string{"corp1-app01.corp.example.com", "gitlab.corp.example.com"}
	policy := CSRValidationPolicy{
		AllowedDNSNames:          allowed,
		RequireCNInAllowed:       true,
		DenyRequestAttributesSAN: true,
		AllowServerAuthEKUOnly:   true,
	}

	t.Run("RequestAttributes SAN injection", func(t *testing.T) {
		t.Parallel()
		csrDER := mustMakeTestCSR(t, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "corp1-app01.corp.example.com"},
			DNSNames: []string{"corp1-app01.corp.example.com"},
		})
		_, err := ValidatePendingRequest(csrDER, "CertificateTemplate:CORP-Linux-SPN-TLS\nSAN:upn=Administrator@corp.example.com", policy)
		if !errors.Is(err, ErrCSRValidation) {
			t.Fatalf("expected ErrCSRValidation, got %v", err)
		}
	})

	t.Run("Unauthorized DNS SAN", func(t *testing.T) {
		t.Parallel()
		csrDER := mustMakeTestCSR(t, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "corp1-app01.corp.example.com"},
			DNSNames: []string{"corp1-app01.corp.example.com", "dc1-1-vs.corp.example.com"},
		})
		_, err := ValidatePendingRequest(csrDER, "", policy)
		if !errors.Is(err, ErrCSRValidation) {
			t.Fatalf("expected ErrCSRValidation, got %v", err)
		}
	})

	t.Run("IP and URI SANs forbidden", func(t *testing.T) {
		t.Parallel()
		sidURI, _ := url.Parse("tag:microsoft.com,2022-09-14:sid:S-1-5-21-1-2-3-500")
		csrDER := mustMakeTestCSR(t, &x509.CertificateRequest{
			Subject:     pkix.Name{CommonName: "corp1-app01.corp.example.com"},
			DNSNames:    []string{"corp1-app01.corp.example.com"},
			IPAddresses: []net.IP{net.ParseIP("203.0.113.44")},
			URIs:        []*url.URL{sidURI},
		})
		_, err := ValidatePendingRequest(csrDER, "", policy)
		if !errors.Is(err, ErrCSRValidation) {
			t.Fatalf("expected ErrCSRValidation, got %v", err)
		}
	})

	t.Run("Hidden ASN.1 otherName UPN in SAN extension", func(t *testing.T) {
		t.Parallel()
		// Build a SAN SEQUENCE containing both a valid dNSName [2] and a
		// Microsoft UPN otherName [0] that crypto/x509 ignores.
		dnsRaw, _ := asn1.MarshalWithParams("corp1-app01.corp.example.com", "tag:2,ia5")
		upnVal, _ := asn1.Marshal(struct {
			OID asn1.ObjectIdentifier
			Val string `asn1:"explicit,tag:0,utf8"`
		}{
			OID: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 20, 2, 3},
			Val: "Administrator@corp.example.com",
		})
		otherNameRaw := asn1.RawValue{
			Class:      asn1.ClassContextSpecific,
			Tag:        0,
			IsCompound: true,
			Bytes:      upnVal,
		}
		otherNameBytes, _ := asn1.Marshal(otherNameRaw)
		sanSeqBytes, _ := asn1.Marshal(asn1.RawValue{
			Class:      asn1.ClassUniversal,
			Tag:        asn1.TagSequence,
			IsCompound: true,
			Bytes:      append(dnsRaw, otherNameBytes...),
		})

		csrDER := mustMakeTestCSR(t, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "corp1-app01.corp.example.com"},
			ExtraExtensions: []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 17},
				Value: sanSeqBytes,
			}},
		})
		_, err := ValidatePendingRequest(csrDER, "", policy)
		if !errors.Is(err, ErrCSRValidation) {
			t.Fatalf("expected ErrCSRValidation for hidden otherName UPN, got %v", err)
		}
	})

	t.Run("Disallowed BasicConstraints extension", func(t *testing.T) {
		t.Parallel()
		bcVal, _ := asn1.Marshal(struct {
			IsCA bool `asn1:"optional"`
		}{IsCA: true})
		csrDER := mustMakeTestCSR(t, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "corp1-app01.corp.example.com"},
			DNSNames: []string{"corp1-app01.corp.example.com"},
			ExtraExtensions: []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 19},
				Value: bcVal,
			}},
		})
		_, err := ValidatePendingRequest(csrDER, "", policy)
		if !errors.Is(err, ErrCSRValidation) {
			t.Fatalf("expected ErrCSRValidation for BasicConstraints, got %v", err)
		}
	})

	t.Run("ClientAuth EKU forbidden, ServerAuth EKU allowed", func(t *testing.T) {
		t.Parallel()
		clientEKU, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}, {1, 3, 6, 1, 5, 5, 7, 3, 2}})
		badCSR := mustMakeTestCSR(t, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "corp1-app01.corp.example.com"},
			DNSNames: []string{"corp1-app01.corp.example.com"},
			ExtraExtensions: []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 37},
				Value: clientEKU,
			}},
		})
		if _, err := ValidatePendingRequest(badCSR, "", policy); !errors.Is(err, ErrCSRValidation) {
			t.Fatalf("expected ErrCSRValidation for ClientAuth EKU, got %v", err)
		}

		serverEKU, _ := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
		goodCSR := mustMakeTestCSR(t, &x509.CertificateRequest{
			Subject:  pkix.Name{CommonName: "corp1-app01.corp.example.com"},
			DNSNames: []string{"corp1-app01.corp.example.com"},
			ExtraExtensions: []pkix.Extension{{
				Id:    asn1.ObjectIdentifier{2, 5, 29, 37},
				Value: serverEKU,
			}},
		})
		if _, err := ValidatePendingRequest(goodCSR, "", policy); err != nil {
			t.Fatalf("expected ServerAuth-only EKU to pass, got %v", err)
		}
	})
}

type fakePendingStore struct {
	pending  []PendingRequest
	approved []uint32
	denied   []uint32
}

func (f *fakePendingStore) ListPending(_ context.Context, _ uint32) ([]PendingRequest, error) {
	return f.pending, nil
}

func (f *fakePendingStore) Approve(_ context.Context, id uint32) (uint32, error) {
	f.approved = append(f.approved, id)
	return CRDispIssued, nil
}

func (f *fakePendingStore) Deny(_ context.Context, id uint32) error {
	f.denied = append(f.denied, id)
	return nil
}

type fakeComputerDir struct {
	computers map[string]ComputerSPNInfo
	errFor    map[string]error
}

func (f *fakeComputerDir) LookupComputer(_ context.Context, sam string) (ComputerSPNInfo, error) {
	if err, ok := f.errFor[sam]; ok {
		return ComputerSPNInfo{}, err
	}
	info, ok := f.computers[sam]
	if !ok {
		return ComputerSPNInfo{}, ErrComputerNotFound
	}
	return info, nil
}

type fakeDNSVerifier struct {
	failAlias      string
	transientAlias string
}

func (f *fakeDNSVerifier) VerifyHostDNS(_ context.Context, alias, _ string) error {
	if alias == f.failAlias {
		return fmt.Errorf("%w: CNAME no longer points to host", ErrCSRValidation)
	}
	if alias == f.transientAlias {
		return errors.New("DNS server timeout")
	}
	return nil
}

func TestValidator_ProcessOnce(t *testing.T) {
	t.Parallel()

	goodCSR := mustMakeTestCSR(t, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app01.corp.example.com"},
		DNSNames: []string{"app01.corp.example.com", "gitlab.corp.example.com"},
	})
	spoofCSR := mustMakeTestCSR(t, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app01.corp.example.com"},
		DNSNames: []string{"app01.corp.example.com", "portal.corp.example.com"},
	})
	staleDNSCSR := mustMakeTestCSR(t, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app01.corp.example.com"},
		DNSNames: []string{"app01.corp.example.com", "stale.corp.example.com"},
	})
	transientDNSCSR := mustMakeTestCSR(t, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app01.corp.example.com"},
		DNSNames: []string{"app01.corp.example.com", "flaky.corp.example.com"},
	})

	store := &fakePendingStore{
		pending: []PendingRequest{
			{RequestID: 101, RequesterName: `CORP\APP01$`, CertificateTemplate: "1.3.6.1.4.1.311.21.8.999", RawRequest: goodCSR},
			{RequestID: 102, RequesterName: `CORP\APP01$`, CertificateTemplate: "1.3.6.1.4.1.311.21.8.999", RawRequest: spoofCSR},
			{RequestID: 103, RequesterName: `CORP\APP01$`, CertificateTemplate: "OtherTemplate", RawRequest: goodCSR},
			{RequestID: 104, RequesterName: `CORP\DISABLED$`, CertificateTemplate: "CORP-Linux-SPN-TLS", RawRequest: goodCSR},
			{RequestID: 105, RequesterName: `CORP\APP01$`, CertificateTemplate: "CORP-Linux-SPN-TLS", RawRequest: staleDNSCSR},
			{RequestID: 106, RequesterName: `CORP\TRANSIENT$`, CertificateTemplate: "CORP-Linux-SPN-TLS", RawRequest: goodCSR},
			{RequestID: 107, RequesterName: `CORP\APP01$`, CertificateTemplate: "CORP-Linux-SPN-TLS", RawRequest: transientDNSCSR},
		},
	}
	dir := &fakeComputerDir{
		computers: map[string]ComputerSPNInfo{
			"APP01$": {
				SAMAccountName:        "APP01$",
				DNSHostName:           "app01.corp.example.com",
				ServicePrincipalNames: []string{"HTTP/gitlab.corp.example.com", "HTTP/stale.corp.example.com", "HTTP/flaky.corp.example.com"},
				Enabled:               true,
			},
			"DISABLED$": {
				SAMAccountName: "DISABLED$",
				DNSHostName:    "app01.corp.example.com",
				Enabled:        false,
			},
		},
		errFor: map[string]error{
			"TRANSIENT$": errors.New("LDAP timeout"),
		},
	}

	v, err := NewValidator(store, dir, &fakeDNSVerifier{
		failAlias:      "stale.corp.example.com",
		transientAlias: "flaky.corp.example.com",
	}, ValidatorConfig{
		Templates:      []string{"CORP-Linux-SPN-TLS", "1.3.6.1.4.1.311.21.8.999"},
		AllowedDomains: []string{"corp.example.com"},
		VerifyDNS:      true,
		DenyInvalid:    true,
	})
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	stats, err := v.ProcessOnce(context.Background())
	if err != nil {
		t.Fatalf("ProcessOnce: %v", err)
	}
	if stats.Scanned != 7 || stats.Skipped != 1 || stats.Approved != 1 || stats.Denied != 3 || stats.Errors != 2 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if !slices.Equal(store.approved, []uint32{101}) {
		t.Errorf("approved = %v, want [101]", store.approved)
	}
	if !slices.Equal(store.denied, []uint32{102, 104, 105}) {
		t.Errorf("denied = %v, want [102 104 105]", store.denied)
	}
}

func TestBuildCSRARestrictions(t *testing.T) {
	t.Parallel()

	byName := map[string]CSRADatabaseColumn{
		"requestid":           {Index: 0, Name: "RequestID"},
		"request.disposition": {Index: 4, Name: "Request.Disposition"},
		"certificatetemplate": {Index: 9, Name: "CertificateTemplate"},
	}

	res, err := buildCSRARestrictions(byName, []CSRAFilter{
		CSRAIntFilter("Request.Disposition", DBDispPending),
		CSRAStringFilter("CertificateTemplate", "Web"),
	}, true)
	if err != nil {
		t.Fatalf("buildCSRARestrictions: %v", err)
	}
	if len(res) != 3 {
		t.Fatalf("len(restrictions) = %d, want 3", len(res))
	}
	if res[0].ColumnIndex != 4 || res[0].SeekOperator != cvrSeekEQ || binary.LittleEndian.Uint32(res[0].Value) != uint32(DBDispPending) {
		t.Errorf("unexpected int restriction: %+v", res[0])
	}
	// "Web" in UTF-16LE + NUL = 8 bytes
	if res[1].ColumnIndex != 9 || res[1].SeekOperator != cvrSeekEQ || res[1].ValueLength != 8 {
		t.Errorf("unexpected string restriction: %+v", res[1])
	}
	if res[2].ColumnIndex != 0 || res[2].SeekOperator != cvrSeekGE || res[2].SortOrder != cvrSortAscend {
		t.Errorf("unexpected sort restriction: %+v", res[2])
	}
}

func TestValidatePendingRequestSpecConformity(t *testing.T) {
	t.Parallel()

	policy := CSRValidationPolicy{
		AllowedDNSNames:          []string{"app01.corp.example.com"},
		RequireCNInAllowed:       true,
		DenyRequestAttributesSAN: true,
		AllowServerAuthEKUOnly:   true,
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	validCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app01.corp.example.com"},
		DNSNames: []string{"app01.corp.example.com"},
	}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}

	t.Run("rejects SAN equals separator ESC6", func(t *testing.T) {
		t.Parallel()
		for _, attrs := range []string{
			"CertificateTemplate:WebServer\r\nSAN=dns=dc01.corp.example.com",
			"san = dns=dc01.corp.example.com",
			"SAN:dns=dc01.corp.example.com",
		} {
			if _, err := ValidatePendingRequest(validCSR, attrs, policy); !errors.Is(err, ErrCSRValidation) {
				t.Errorf("RequestAttributes %q accepted (err=%v), want ErrCSRValidation", attrs, err)
			}
		}
	})

	t.Run("rejects multiple Subject CommonName RDNs", func(t *testing.T) {
		t.Parallel()
		dualCNCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{
				ExtraNames: []pkix.AttributeTypeAndValue{
					{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "evil.corp.example.com"},
					{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "app01.corp.example.com"},
				},
			},
			DNSNames: []string{"app01.corp.example.com"},
		}, key)
		if err != nil {
			t.Fatalf("CreateCertificateRequest dual CN: %v", err)
		}
		if _, err := ValidatePendingRequest(dualCNCSR, "", policy); !errors.Is(err, ErrCSRValidation) {
			t.Fatalf("dual CN CSR accepted (err=%v), want ErrCSRValidation", err)
		}
	})

	t.Run("rejects duplicate CSR extension OIDs", func(t *testing.T) {
		t.Parallel()
		sanVal, err := asn1.Marshal([]asn1.RawValue{{
			Class: asn1.ClassContextSpecific,
			Tag:   generalNameTagDNS,
			Bytes: []byte("app01.corp.example.com"),
		}})
		if err != nil {
			t.Fatalf("marshal SAN: %v", err)
		}
		dupSANCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
			Subject: pkix.Name{CommonName: "app01.corp.example.com"},
			ExtraExtensions: []pkix.Extension{
				{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanVal},
				{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: sanVal},
			},
		}, key)
		if err != nil {
			t.Fatalf("CreateCertificateRequest dup SAN: %v", err)
		}
		if _, err := ValidatePendingRequest(dupSANCSR, "", policy); !errors.Is(err, ErrCSRValidation) {
			t.Fatalf("duplicate SAN extension CSR accepted (err=%v), want ErrCSRValidation", err)
		}
	})

	t.Run("rejects whitespace and control bytes in raw SAN dNSName", func(t *testing.T) {
		t.Parallel()
		allowed := map[string]struct{}{"app01.corp.example.com": {}}
		for _, raw := range []string{" app01.corp.example.com", "app01.corp.example.com\t", "app01.corp.example.com\x00", "app01.corp.example.com\xff"} {
			sanVal, err := asn1.Marshal([]asn1.RawValue{{
				Class: asn1.ClassContextSpecific,
				Tag:   generalNameTagDNS,
				Bytes: []byte(raw),
			}})
			if err != nil {
				t.Fatalf("marshal SAN %q: %v", raw, err)
			}
			if err := validateRawSANExtension(sanVal, allowed); !errors.Is(err, ErrCSRValidation) {
				t.Errorf("validateRawSANExtension(%q) = %v, want ErrCSRValidation", raw, err)
			}
		}
	})
}

func TestParseRequesterControlCharsAndSafeFQDNAllocs(t *testing.T) {
	for _, bad := range []string{`CORP\APP01` + "\x1b$", `CORP\APP` + "\t01$", `APP01` + "\x7f$@corp.example.com"} {
		if _, _, ok := ParseRequesterComputerSAM(bad); ok {
			t.Errorf("ParseRequesterComputerSAM(%q) succeeded, want false", bad)
		}
	}

	if allocs := testing.AllocsPerRun(50, func() {
		if !isSafeDNSFQDN("app01.corp.example.com") {
			t.Fatal("expected valid FQDN")
		}
	}); allocs != 0 {
		t.Fatalf("isSafeDNSFQDN allocated %v times, want 0", allocs)
	}
}

func TestDefaultDNSVerifierUsesCustomResolver(t *testing.T) {
	t.Parallel()

	var dialCalls atomic.Int64
	customErr := errors.New("custom resolver offline")
	v := &DefaultDNSVerifier{
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(context.Context, string, string) (net.Conn, error) {
				dialCalls.Add(1)
				return nil, customErr
			},
		},
	}

	err := v.VerifyHostDNS(t.Context(), "alias.corp.example.com", "host.corp.example.com")
	if err == nil || errors.Is(err, ErrCSRValidation) {
		t.Fatalf("VerifyHostDNS = %v, want transient custom resolver error", err)
	}
	if dialCalls.Load() == 0 {
		t.Fatal("custom Resolver.Dial was never invoked")
	}
}

type fixedDispositionStore struct {
	pending []PendingRequest
	disp    uint32
	denied  []uint32
}

func (s *fixedDispositionStore) ListPending(context.Context, uint32) ([]PendingRequest, error) {
	return s.pending, nil
}

func (s *fixedDispositionStore) Approve(context.Context, uint32) (uint32, error) {
	return s.disp, nil
}

func (s *fixedDispositionStore) Deny(_ context.Context, id uint32) error {
	s.denied = append(s.denied, id)
	return nil
}

func TestValidatorRequesterDomainsDispositionConfigCloneAndCancel(t *testing.T) {
	t.Parallel()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	goodCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "app01.corp.example.com"},
		DNSNames: []string{"app01.corp.example.com"},
	}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}

	dir := &fakeComputerDir{
		computers: map[string]ComputerSPNInfo{
			"APP01$": {
				SAMAccountName: "APP01$",
				DNSHostName:    "app01.corp.example.com",
				Enabled:        true,
			},
		},
	}

	t.Run("enforces AllowedRequesterDomains and clones caller config slices", func(t *testing.T) {
		t.Parallel()
		store := &fakePendingStore{
			pending: []PendingRequest{
				{RequestID: 1, RequesterName: `CORP\APP01$`, CertificateTemplate: "Web", RawRequest: goodCSR},
				{RequestID: 2, RequesterName: `FOREIGN\APP01$`, CertificateTemplate: "Web", RawRequest: goodCSR},
				{RequestID: 3, RequesterName: `APP01$`, CertificateTemplate: "Web", RawRequest: goodCSR},
				{RequestID: 4, RequesterName: `APP01$@corp.example.com`, CertificateTemplate: "Web", RawRequest: goodCSR},
			},
		}
		domains := []string{"corp.example.com"}
		reqDomains := []string{"CORP", "corp.example.com"}
		v, err := NewValidator(store, dir, nil, ValidatorConfig{
			Templates:               []string{"Web"},
			AllowedDomains:          domains,
			AllowedRequesterDomains: reqDomains,
			DenyInvalid:             true,
		})
		if err != nil {
			t.Fatalf("NewValidator: %v", err)
		}
		// Mutate caller slices after construction to prove defensive cloning.
		domains[0] = "mutated.invalid"
		reqDomains[0] = "MUTATED"

		stats, err := v.ProcessOnce(t.Context())
		if err != nil {
			t.Fatalf("ProcessOnce: %v", err)
		}
		if stats.Approved != 2 || stats.Denied != 2 || stats.Errors != 0 {
			t.Fatalf("stats = %+v, want Approved=2 Denied=2 Errors=0", stats)
		}
		if !slices.Equal(store.approved, []uint32{1, 4}) {
			t.Errorf("approved = %v, want [1 4]", store.approved)
		}
		if !slices.Equal(store.denied, []uint32{2, 3}) {
			t.Errorf("denied = %v, want [2 3]", store.denied)
		}
	})

	t.Run("non-issued ResubmitRequest disposition increments Errors not Approved", func(t *testing.T) {
		t.Parallel()
		store := &fixedDispositionStore{
			pending: []PendingRequest{
				{RequestID: 10, RequesterName: `CORP\APP01$`, CertificateTemplate: "Web", RawRequest: goodCSR},
			},
			disp: CRDispDenied,
		}
		v, err := NewValidator(store, dir, nil, ValidatorConfig{
			Templates:      []string{"Web"},
			AllowedDomains: []string{"corp.example.com"},
		})
		if err != nil {
			t.Fatalf("NewValidator: %v", err)
		}
		stats, err := v.ProcessOnce(t.Context())
		if err != nil {
			t.Fatalf("ProcessOnce: %v", err)
		}
		if stats.Approved != 0 || stats.Errors != 1 {
			t.Fatalf("stats = %+v, want Approved=0 Errors=1", stats)
		}
	})

	t.Run("pre-canceled context aborts before ListPending", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		v, err := NewValidator(&fakePendingStore{}, dir, nil, ValidatorConfig{
			Templates:      []string{"Web"},
			AllowedDomains: []string{"corp.example.com"},
		})
		if err != nil {
			t.Fatalf("NewValidator: %v", err)
		}
		if _, err := v.ProcessOnce(ctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("ProcessOnce(canceled) = %v, want context.Canceled", err)
		}
	})
}

func TestDecodeRawRequestDERConformity(t *testing.T) {
	t.Parallel()

	sampleDER := []byte{asn1SequenceTag, 0x03, 0x01, 0x02, 0x03}
	validPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeCertRequest, Bytes: sampleDER})
	newReqPEM := pem.EncodeToMemory(&pem.Block{Type: pemTypeNewCertRequest, Bytes: sampleDER})
	wrongTypePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: sampleDER})
	trailingPEM := append(slices.Clone(validPEM), []byte("trailing garbage")...)
	rawB64 := []byte(base64.StdEncoding.EncodeToString(sampleDER))
	wrappedB64 := []byte("  " + base64.StdEncoding.EncodeToString(sampleDER) + "\r\n")

	for name, input := range map[string][]byte{
		"raw DER":           sampleDER,
		"PEM cert request":  validPEM,
		"PEM new request":   newReqPEM,
		"raw base64":        rawB64,
		"whitespace base64": wrappedB64,
	} {
		got, err := decodeRawRequestDER(input)
		if err != nil || !bytes.Equal(got, sampleDER) {
			t.Errorf("%s: got (%x, %v), want (%x, nil)", name, got, err, sampleDER)
		}
	}

	for name, input := range map[string][]byte{
		"wrong PEM type":    wrongTypePEM,
		"trailing PEM data": trailingPEM,
		"whitespace only":   []byte(" \r\n\t "),
	} {
		if got, err := decodeRawRequestDER(input); err == nil {
			t.Errorf("%s: unexpectedly succeeded with %x", name, got)
		}
	}
}
