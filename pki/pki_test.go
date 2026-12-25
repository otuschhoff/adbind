package pki

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

func TestParseCAPropID(t *testing.T) {
	id, typ, name, err := ParseCAPropID("caname", "")
	if err != nil {
		t.Fatalf("ParseCAPropID(caname): %v", err)
	}
	if id != 0x06 || typ != PropTypeString || name != "CR_PROP_CANAME" {
		t.Fatalf("got (%#x, %d, %q), want (0x06, %d, CR_PROP_CANAME)", id, typ, name, PropTypeString)
	}

	id, typ, _, err = ParseCAPropID("0x1d", "string")
	if err != nil {
		t.Fatalf("ParseCAPropID(0x1d): %v", err)
	}
	if id != 0x1d || typ != PropTypeString {
		t.Fatalf("got (%#x, %d), want (0x1d, %d)", id, typ, PropTypeString)
	}

	if _, _, _, err := ParseCAPropID("not-a-prop", ""); err == nil {
		t.Fatal("expected error for unknown property")
	}
}

func TestDecodeCATransProps(t *testing.T) {
	nameBytes, err := encodeUTF16LE("CA Name\x00")
	if err != nil {
		t.Fatalf("encodeUTF16LE: %v", err)
	}
	buf := make([]byte, 12+len(nameBytes))
	binary.LittleEndian.PutUint32(buf[0:4], 0x06)
	buf[4] = byte(PropTypeString) | 0x10
	binary.LittleEndian.PutUint32(buf[8:12], 12)
	copy(buf[12:], nameBytes)

	props := DecodeCATransProps(1, buf)
	if len(props) != 1 {
		t.Fatalf("len(props) = %d, want 1", len(props))
	}
	if props[0].PropID != 0x06 || props[0].PropType != PropTypeString || !props[0].Indexed || props[0].DisplayName != "CA Name" {
		t.Fatalf("unexpected prop: %+v", props[0])
	}
}

func TestDecodeCAInfo(t *testing.T) {
	buf := make([]byte, 40)
	binary.LittleEndian.PutUint32(buf[0:4], 40)
	binary.LittleEndian.PutUint32(buf[4:8], 1)
	binary.LittleEndian.PutUint32(buf[8:12], 2)
	binary.LittleEndian.PutUint32(buf[12:16], 1)
	binary.LittleEndian.PutUint32(buf[16:20], 1)
	binary.LittleEndian.PutUint32(buf[20:24], 45)
	binary.LittleEndian.PutUint32(buf[24:28], 0)
	binary.LittleEndian.PutUint32(buf[28:32], 0)
	binary.LittleEndian.PutUint32(buf[32:36], 0)
	binary.LittleEndian.PutUint32(buf[36:40], 1)

	info, err := DecodeCAInfo(buf)
	if err != nil {
		t.Fatalf("DecodeCAInfo: %v", err)
	}
	if info.CAType != 1 || info.CASigCertCount != 2 || info.AdvancedServer != 1 {
		t.Fatalf("unexpected CAInfo: %+v", info)
	}
	if CATypeName(info.CAType) != "Enterprise Subordinate CA" {
		t.Fatalf("CATypeName = %q", CATypeName(info.CAType))
	}
	if _, err := DecodeCAInfo(make([]byte, 12)); err == nil {
		t.Fatal("expected error for short CAINFO buffer")
	}
}

func TestParseCATemplates(t *testing.T) {
	raw := "WebServer\n1.3.6.1.4.1.311.21.8.1\nMachine\n\nSubCA\n1.3.6.1.4.1.311.21.8.2\n"
	got := ParseCATemplates(raw)
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	if got[0].Name != "Machine" || got[1].Name != "SubCA" || got[2].Name != "WebServer" {
		t.Fatalf("unexpected sorted templates: %+v", got)
	}
}

func TestDecodeADTemplateAndInterval(t *testing.T) {
	twoYears := make([]byte, 8)
	ticks := -int64(2*365*24*3600) * 10_000_000
	binary.LittleEndian.PutUint64(twoYears, uint64(ticks)) //nolint:gosec // Intentional two's-complement negative FILETIME duration.
	if got := DecodeADInterval(twoYears); got != "2y" {
		t.Fatalf("DecodeADInterval(2y) = %q, want 2y", got)
	}

	entry := adclient.Entry{
		Attributes: []adldap.Attribute{
			{Name: "cn", Values: [][]byte{[]byte("WebServer")}},
			{Name: "flags", Values: [][]byte{[]byte("64")}},
			{Name: "msPKI-Template-Schema-Version", Values: [][]byte{[]byte("2")}},
			{Name: "revision", Values: [][]byte{[]byte("100")}},
			{Name: "msPKI-Template-Minor-Revision", Values: [][]byte{[]byte("3")}},
			{Name: "msPKI-Minimal-Key-Size", Values: [][]byte{[]byte("2048")}},
			{Name: "msPKI-Certificate-Name-Flag", Values: [][]byte{[]byte("1")}},
			{Name: "pKIExpirationPeriod", Values: [][]byte{twoYears}},
			{Name: "pKIExtendedKeyUsage", Values: [][]byte{[]byte("1.3.6.1.5.5.7.3.1")}},
		},
	}
	info := DecodeADTemplate(entry)
	if info.CN != "WebServer" || info.Type != "Machine" || info.Validity != "2y" || !info.HasSupplySubj {
		t.Fatalf("unexpected ADTemplateInfo: %+v", info)
	}
	if len(info.EKUs) != 1 || info.EKUs[0] != "ServerAuth" {
		t.Fatalf("unexpected EKUs: %+v", info.EKUs)
	}
}

func TestSelectEnrollmentService(t *testing.T) {
	ctx := context.Background()
	single := []directory.EnrollmentService{
		{Name: "SUBCA-1", DNSHostName: "pki01.example.com"},
	}
	host, ca, err := SelectEnrollmentService(ctx, single, "", "")
	if err != nil || host != "pki01.example.com" || ca != "SUBCA-1" {
		t.Fatalf("got (%q, %q, %v)", host, ca, err)
	}

	multi := []directory.EnrollmentService{
		{Name: "SUBCA-1", DNSHostName: "pki01.example.com"},
		{Name: "SUBCA-2", DNSHostName: "pki02.example.com"},
	}
	if _, _, selErr := SelectEnrollmentService(ctx, multi, "", ""); !errors.Is(selErr, ErrAmbiguousCA) {
		t.Fatalf("expected ErrAmbiguousCA for ambiguous multi-CA selection, got %v", selErr)
	}
	if _, _, selErr := SelectEnrollmentService(ctx, nil, "", ""); !errors.Is(selErr, ErrNoEnrollmentServices) {
		t.Fatalf("expected ErrNoEnrollmentServices for empty list, got %v", selErr)
	}
	host, ca, err = SelectEnrollmentService(ctx, multi, "", "subca-2")
	if err != nil || host != "pki02.example.com" || ca != "SUBCA-2" {
		t.Fatalf("got (%q, %q, %v)", host, ca, err)
	}
}

func TestGenerateKeyAndCSRAndFallback(t *testing.T) {
	keyPEM, csrDER, err := GenerateKeyAndCSR(CSRSpec{CN: "web.example.com", DNSNames: []string{"web.example.com"}}, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("GenerateKeyAndCSR: %v", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatal("failed to decode key PEM")
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("ParsePKCS8PrivateKey: %v", err)
	}
	ecKey, ok := priv.(*ecdsa.PrivateKey)
	if !ok || ecKey.Curve != elliptic.P384() {
		t.Fatalf("expected ECDSA P-384, got %T", priv)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil || csr.Subject.CommonName != "web.example.com" {
		t.Fatalf("unexpected CSR: %v %+v", err, csr)
	}

	// Weak key rejected without Force.
	if _, _, valErr := ValidateKeySpec(CSRSpec{KeyType: "rsa", KeyBits: 2048}, &bytes.Buffer{}); !errors.Is(valErr, ErrWeakKey) {
		t.Fatalf("expected ErrWeakKey for weak RSA-2048, got %v", valErr)
	}

	// Auto fallback from ECDSA-384 to RSA-4096.
	var calls int
	var warn bytes.Buffer
	keyPEM, res, err := EnrollWithFallback(CSRSpec{CN: "web.example.com", KeyType: "auto"}, &warn, func(_ []byte) (EnrollResult, error) {
		calls++
		if calls == 1 {
			return EnrollResult{Disposition: CRDispDenied, DispositionMessage: "ECDSA unsupported"}, nil
		}
		return EnrollResult{RequestID: 42, Disposition: CRDispIssued}, nil
	})
	if err != nil || calls != 2 || res.RequestID != 42 {
		t.Fatalf("fallback got calls=%d res=%+v err=%v", calls, res, err)
	}
	block, _ = pem.Decode(keyPEM)
	priv, _ = x509.ParsePKCS8PrivateKey(block.Bytes)
	rsaKey, ok := priv.(*rsa.PrivateKey)
	if !ok || rsaKey.N.BitLen() != 4096 {
		t.Fatalf("expected RSA-4096 after fallback, got %T", priv)
	}
	if !strings.Contains(warn.String(), "falling back to RSA-4096") {
		t.Fatalf("expected fallback info message, got %q", warn.String())
	}
}

func TestNormalizeCSRSpec(t *testing.T) {
	got := NormalizeCSRSpec(CSRSpec{Aliases: []string{"app"}}, "web01.example.com", "example.com")
	if got.CN != "web01.example.com" {
		t.Fatalf("CN = %q, want web01.example.com", got.CN)
	}
	if len(got.DNSNames) != 2 || got.DNSNames[0] != "web01.example.com" || got.DNSNames[1] != "app.example.com" {
		t.Fatalf("DNSNames = %v", got.DNSNames)
	}
}

func TestLoadCSRBytes(t *testing.T) {
	dir := t.TempDir()
	raw := []byte{0x30, 0x03, 0x02, 0x01, 0x00}
	derPath := filepath.Join(dir, "req.der")
	if err := os.WriteFile(derPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := LoadCSRBytes(derPath)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("LoadCSRBytes(der) = (%v, %v)", got, err)
	}
	if _, err := LoadCSRBytes(filepath.Join(dir, "missing.pem")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected ErrNotExist, got %v", err)
	}
	oversizedPath := filepath.Join(dir, "big.der")
	if err := os.WriteFile(oversizedPath, make([]byte, maxCSRFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCSRBytes(oversizedPath); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected max-size error, got %v", err)
	}
}

func TestCSRAHelpers(t *testing.T) {
	if got := FormatCARoles(0x3); got != "CA_ACCESS_ADMIN, CA_ACCESS_OFFICER" {
		t.Fatalf("FormatCARoles = %q", got)
	}
	if got := CSRADispositionName(20); got != "Issued (20)" {
		t.Fatalf("CSRADispositionName(20) = %q", got)
	}
	if r, err := ParseRevocationReason("keyCompromise"); err != nil || r != CRLReasonKeyCompromise {
		t.Fatalf("ParseRevocationReason = (%d, %v)", r, err)
	}
	if s, err := normalizeHexSerial("0X1a2B"); err != nil || s != "1a2B" {
		t.Fatalf("normalizeHexSerial(0X1a2B) = (%q, %v)", s, err)
	}
	if _, err := normalizeHexSerial("0xZZZ"); err == nil {
		t.Fatal("expected error for non-hex serial")
	}
	if got := parseAttrInt32([]byte("99999999999999")); got != 0 {
		t.Fatalf("parseAttrInt32(overflow) = %d, want 0", got)
	}
}

func TestWritePrivateKeyFile(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "server.key")

	// Pre-create with overly permissive mode and verify atomic replacement enforces 0600.
	if err := os.WriteFile(keyPath, []byte("old"), 0o644); err != nil { //nolint:gosec // Intentionally creates overly permissive file to verify mode tightening.
		t.Fatal(err)
	}
	payload := []byte("-----BEGIN PRIVATE KEY-----\ntest\n-----END PRIVATE KEY-----\n")
	if err := WritePrivateKeyFile(keyPath, payload); err != nil {
		t.Fatalf("WritePrivateKeyFile: %v", err)
	}
	info, err := os.Lstat(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 0600", info.Mode().Perm())
	}

	// Symlink target must be rejected.
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(keyPath, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateKeyFile(linkPath, payload); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}
}

func TestOpenICPRRejectsNamedPipeWithoutKerberos(t *testing.T) {
	t.Parallel()

	_, err := OpenICPR(t.Context(), Options{
		Host:    "ca01.corp.example.com",
		UseSSPI: true,
	}, DefaultICPREndpoint, "")
	if err == nil || !strings.Contains(err.Error(), "SMB2 named pipe requires a Kerberos client") {
		t.Fatalf("expected SMB2 named pipe rejection without Kerberos client, got: %v", err)
	}
}

func TestEnrollWithFallbackClearsKeyOnSubmitError(t *testing.T) {
	t.Parallel()

	keyPEM, _, err := EnrollWithFallback(
		CSRSpec{CN: "host01.corp.example.com", KeyType: KeyTypeECDSA},
		io.Discard,
		func([]byte) (EnrollResult, error) {
			return EnrollResult{}, errors.New("ca rejected")
		},
	)
	if err == nil {
		t.Fatal("expected submit error")
	}
	if keyPEM != nil {
		t.Fatalf("expected nil keyPEM on submit error, got %d bytes", len(keyPEM))
	}
}

func TestNilSessionGuardsAndNilContextClose(t *testing.T) {
	t.Parallel()

	var nilCtx context.Context
	var icprSess *ICPRSession
	icprSess.Close(nilCtx)
	if _, err := icprSess.Probe(t.Context()); err == nil {
		t.Fatal("expected error from nil ICPRSession.Probe")
	}
	if _, err := icprSess.Request(t.Context(), 0, 0, "", nil); err == nil {
		t.Fatal("expected error from nil ICPRSession.Request")
	}

	var wcceSess *WCCESession
	wcceSess.Close(nilCtx)
	if err := wcceSess.Ping(t.Context()); err == nil {
		t.Fatal("expected error from nil WCCESession.Ping")
	}
	if _, err := wcceSess.Request2(t.Context(), 0, 0, "", "", nil); err == nil {
		t.Fatal("expected error from nil WCCESession.Request2")
	}

	var csraSess *CSRASession
	csraSess.Close(nilCtx)
	if _, err := csraSess.GetMyRoles(t.Context()); err == nil {
		t.Fatal("expected error from nil CSRASession.GetMyRoles")
	}
	if _, err := csraSess.ListRows(t.Context(), CSRAListOptions{StartRow: 1}); err == nil {
		t.Fatal("expected error from nil CSRASession.ListRows")
	}
	if err := csraSess.DenyRequest(t.Context(), 1); err == nil {
		t.Fatal("expected error from nil CSRASession.DenyRequest")
	}

	var ocspaSess *OCSPASession
	ocspaSess.Close(nilCtx)
	if err := ocspaSess.Ping(t.Context()); err == nil {
		t.Fatal("expected error from nil OCSPASession.Ping")
	}
	if _, err := ocspaSess.GetProperty(t.Context(), "Provider"); err == nil {
		t.Fatal("expected error from nil OCSPASession.GetProperty")
	}
}

func TestSelectEnrollmentServiceHostAndCADisambiguation(t *testing.T) {
	t.Parallel()

	services := []directory.EnrollmentService{
		{Name: "SUBCA-A", DisplayName: "Sub CA A", DNSHostName: "ca01.corp.example.com"},
		{Name: "SUBCA-B", DisplayName: "Sub CA B", DNSHostName: "ca01.corp.example.com"},
	}

	host, ca, err := SelectEnrollmentService(t.Context(), services, "ca01.corp.example.com", "SUBCA-B")
	if err != nil || host != "ca01.corp.example.com" || ca != "SUBCA-B" {
		t.Fatalf("SelectEnrollmentService(host+ca) = (%q, %q, %v), want (ca01.corp.example.com, SUBCA-B, nil)", host, ca, err)
	}

	if _, _, err := SelectEnrollmentService(t.Context(), services, "ca01.corp.example.com", "NONEXISTENT"); !errors.Is(err, ErrNoEnrollmentServices) {
		t.Fatalf("expected ErrNoEnrollmentServices for mismatched CA on host, got: %v", err)
	}
}

func TestEncodeCSRAFilterBounds(t *testing.T) {
	t.Parallel()

	cols := map[string]CSRADatabaseColumn{"commonname": {Index: 1, Name: "CommonName"}}
	huge := strings.Repeat("a", maxCSRAFilterBytes)
	if _, err := encodeCSRAFilter(cols, CSRAStringFilter("CommonName", huge)); err == nil {
		t.Fatal("expected oversized CSRA string filter to fail")
	}
}

func TestEnrollWithFallbackNilSubmitAndPanicWipesKey(t *testing.T) {
	t.Parallel()

	spec := CSRSpec{CN: "host.example.com", DNSNames: []string{"host.example.com"}}
	if _, _, err := EnrollWithFallback(spec, nil, nil); err == nil {
		t.Fatal("expected error when submit callback is nil")
	}

	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _, _ = EnrollWithFallback(spec, nil, func([]byte) (EnrollResult, error) {
			panic("synthetic submit panic")
		})
	}()
	if !panicked {
		t.Fatal("expected submit panic to propagate after wiping key")
	}
}

func TestCSRAListColumnsCachedClonesSliceAndHonorsCanceledContext(t *testing.T) {
	t.Parallel()

	s := &CSRASession{
		cachedCols: []CSRADatabaseColumn{{Index: 1, Name: "RequestID"}},
	}
	got, err := s.listColumnsCached(t.Context())
	if err != nil || len(got) != 1 {
		t.Fatalf("listColumnsCached = (%v, %v), want 1 column", got, err)
	}
	got[0].Name = "Mutated"
	again, err := s.listColumnsCached(t.Context())
	if err != nil || again[0].Name != "RequestID" {
		t.Fatalf("caller mutation leaked into cachedCols: %+v", again)
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	empty := &CSRASession{}
	if _, err := empty.listColumnsCached(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled listColumnsCached = %v, want context.Canceled", err)
	}
}

func TestDecodeADIntervalAndFormatCompactDurationOverflowSafety(t *testing.T) {
	t.Parallel()

	var minInt64Buf [8]byte
	binary.LittleEndian.PutUint64(minInt64Buf[:], uint64(1)<<63)
	got := DecodeADInterval(minInt64Buf[:])
	if got == "" || strings.HasPrefix(got, "-") {
		t.Fatalf("DecodeADInterval(MinInt64) = %q, want non-empty positive duration", got)
	}

	over292Years := uint64(math.MaxInt64/int64(time.Second)) + 17
	formatted := FormatCompactDuration(over292Years)
	if strings.HasPrefix(formatted, "-") || !strings.HasSuffix(formatted, "s") {
		t.Fatalf("FormatCompactDuration(%d) = %q, want non-negative seconds fallback", over292Years, formatted)
	}
}

func TestOpenICPRTrimmedEndpointAndCancel(t *testing.T) {
	t.Parallel()

	if _, err := buildICPRDialOptions(t.Context(), "ca01.corp.example.com", "  ncacn_np:[\\pipe\\cert]  ", "", DefaultTimeout, Options{}); err == nil || !strings.Contains(err.Error(), "Kerberos client") {
		t.Fatalf("buildICPRDialOptions(trimmed named pipe, nil krb) = %v, want Kerberos client error", err)
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := OpenICPR(canceled, Options{Host: "ca01.corp.example.com", UseSSPI: true}, DefaultICPREndpoint, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("OpenICPR(canceled) = %v, want context.Canceled", err)
	}
}

func TestOCSPASessionNilAndZeroValueGuards(t *testing.T) {
	t.Parallel()

	for _, s := range []*OCSPASession{nil, {}} {
		if err := s.Ping(t.Context()); err == nil {
			t.Fatal("expected Ping error on uninitialized OCSPASession")
		}
		if _, err := s.GetMyRoles(t.Context()); err == nil {
			t.Fatal("expected GetMyRoles error on uninitialized OCSPASession")
		}
		if _, err := s.GetProperty(t.Context(), "SigningFlags"); err == nil {
			t.Fatal("expected GetProperty error on uninitialized OCSPASession")
		}
		if _, err := s.GetHashAlgorithms(t.Context(), "cfg-1"); err == nil {
			t.Fatal("expected GetHashAlgorithms error on uninitialized OCSPASession")
		}
	}
}

func TestFormatCAListBuilderOutput(t *testing.T) {
	t.Parallel()

	services := []directory.EnrollmentService{
		{Name: "CORP-CA1", DNSHostName: "ca1.corp.example.com"},
		{Name: "CORP-CA2", DNSHostName: "ca2.corp.example.com"},
	}
	want := "CORP-CA1 (ca1.corp.example.com), CORP-CA2 (ca2.corp.example.com)"
	if got := FormatCAList(services); got != want {
		t.Fatalf("FormatCAList = %q, want %q", got, want)
	}
}
