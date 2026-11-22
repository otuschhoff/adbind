package join

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/types"
)

func TestDetectDomainFromHostname(t *testing.T) {
	if got := detectDomainFromHostname("host.example.com"); got != "example.com" {
		t.Fatalf("detectDomainFromHostname = %q, want %q", got, "example.com")
	}
	if got := detectDomainFromHostname("host"); got != "" {
		t.Fatalf("detectDomainFromHostname(host) = %q, want empty", got)
	}
}

func TestNormalizeAdminBindUser(t *testing.T) {
	if got := normalizeAdminBindUser("administrator", "example.com"); got != "administrator@example.com" {
		t.Fatalf("normalizeAdminBindUser simple = %q", got)
	}
	if got := normalizeAdminBindUser("EXAMPLE\\administrator", "example.com"); got != "EXAMPLE\\administrator" {
		t.Fatalf("normalizeAdminBindUser domain qualified = %q", got)
	}
	if got := normalizeAdminBindUser("admin@example.com", "example.com"); got != "admin@example.com" {
		t.Fatalf("normalizeAdminBindUser upn = %q", got)
	}
}

func TestEncodeUnicodePassword(t *testing.T) {
	encoded := encodeUnicodePassword("Secret123")
	if len(encoded)%2 != 0 {
		t.Fatalf("encoded password length should be even, got %d", len(encoded))
	}
	decoded := make([]uint16, len(encoded)/2)
	for idx := range decoded {
		decoded[idx] = binary.LittleEndian.Uint16([]byte(encoded[idx*2 : idx*2+2]))
	}
	parts := make([]rune, len(decoded))
	for idx, value := range decoded {
		parts[idx] = rune(value)
	}
	if got := string(parts); got != "\"Secret123\"" {
		t.Fatalf("decoded password encoding = %q", got)
	}
}

func TestBuildMergedKeytabReplacesManagedPrincipals(t *testing.T) {
	tmpDir := t.TempDir()
	keytabPath := filepath.Join(tmpDir, "krb5.keytab")

	existing := keytab.New()
	if err := existing.AddEntry("HOST1$", "EXAMPLE.COM", "oldpass", time.Unix(1000, 0).UTC(), 1, 18); err != nil {
		t.Fatalf("AddEntry existing machine: %v", err)
	}
	if err := existing.AddEntry("nfs/server", "EXAMPLE.COM", "servicepass", time.Unix(1000, 0).UTC(), 1, 18); err != nil {
		t.Fatalf("AddEntry existing unrelated: %v", err)
	}
	data, err := existing.Marshal()
	if err != nil {
		t.Fatalf("Marshal existing keytab: %v", err)
	}
	if writeErr := os.WriteFile(keytabPath, data, 0o600); writeErr != nil {
		t.Fatalf("WriteFile existing keytab: %v", writeErr)
	}

	opts := &resolvedOptions{
		Realm:            "EXAMPLE.COM",
		FQDN:             "host1.example.com",
		ComputerPassword: "newpass",
		KeytabPath:       keytabPath,
		KeytabPrincipals: buildKeytabPrincipals("host1", "host1.example.com"),
	}

	mergedBytes, err := buildMergedKeytab(opts, 263)
	if err != nil {
		t.Fatalf("buildMergedKeytab: %v", err)
	}
	merged := keytab.New()
	if err := merged.Unmarshal(mergedBytes); err != nil {
		t.Fatalf("Unmarshal merged keytab: %v", err)
	}

	var host1Count int
	var unrelatedFound bool
	for _, entry := range merged.Entries {
		principal := strings.Join(entry.Principal.Components, "/") + "@" + entry.Principal.Realm
		if principal == "HOST1$@EXAMPLE.COM" {
			host1Count++
		}
		if principal == "nfs/server@EXAMPLE.COM" {
			unrelatedFound = true
		}
	}
	if host1Count != 2 {
		t.Fatalf("expected two managed HOST1$ entries (aes256/aes128), got %d", host1Count)
	}
	if !unrelatedFound {
		t.Fatalf("expected unrelated service principal to be preserved")
	}
	if _, kvno, err := merged.GetEncryptionKey(types.PrincipalName{NameString: []string{"HOST1$"}}, "EXAMPLE.COM", 263, 18); err != nil {
		t.Fatalf("GetEncryptionKey HOST1$ kvno 263 aes256: %v", err)
	} else if kvno != 263 {
		t.Fatalf("GetEncryptionKey kvno = %d, want 263", kvno)
	}
}

func TestLoadCustomRootCAs_InvalidPEM(t *testing.T) {
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caPath, []byte("not a pem"), 0o600); err != nil {
		t.Fatalf("WriteFile ca.pem: %v", err)
	}

	if _, err := buildLDAPTLSConfig("dc.example.com", caPath); err == nil {
		t.Fatalf("buildLDAPTLSConfig should fail for invalid pem")
	}
}

func TestLoadCustomRootCAs_ValidPEM(t *testing.T) {
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.pem")
	if err := os.WriteFile(caPath, []byte(testCAPEM(t)), 0o600); err != nil {
		t.Fatalf("WriteFile ca.pem: %v", err)
	}

	config, err := buildLDAPTLSConfig("dc.example.com", caPath)
	if err != nil {
		t.Fatalf("loadCustomRootCAs valid pem: %v", err)
	}
	if config.RootCAs == nil || config.InsecureSkipVerify || config.VerifyConnection == nil {
		t.Fatalf("buildLDAPTLSConfig did not establish verified host/additional trust")
	}
}

func TestResolveOptions_ComputerNameTooLong(t *testing.T) {
	origHostname := hostnameFunc
	hostnameFunc = func() (string, error) { return "host.example.com", nil }
	defer func() { hostnameFunc = origHostname }()

	_, err := resolveOptions(Options{
		Domain:        "example.com",
		AdminUser:     "administrator",
		AdminPassword: "secret",
		ComputerName:  "this-computer-name-is-too-long",
	})
	if err == nil {
		t.Fatalf("resolveOptions should fail for too-long computer name")
	}
	if !strings.Contains(err.Error(), "NetBIOS limit") {
		t.Fatalf("resolveOptions error = %q, want NetBIOS limit mention", err)
	}
}

func TestResolveOptions_ComputerNameMaxLengthAllowed(t *testing.T) {
	origHostname := hostnameFunc
	hostnameFunc = func() (string, error) { return "host.example.com", nil }
	defer func() { hostnameFunc = origHostname }()

	resolved, err := resolveOptions(Options{
		Domain:        "example.com",
		AdminUser:     "administrator",
		AdminPassword: "secret",
		ComputerName:  "fifteencharname",
	})
	if err != nil {
		t.Fatalf("resolveOptions max length should pass: %v", err)
	}
	if resolved.ComputerShort != "fifteencharname" {
		t.Fatalf("ComputerShort = %q, want %q", resolved.ComputerShort, "fifteencharname")
	}
}

func TestAnnotateLDAPObjectWriteError_SPNConflict(t *testing.T) {
	err := &ldap.Error{ResultCode: ldap.LDAPResultAttributeOrValueExists, Err: errors.New("servicePrincipalName collision")}
	wrapped := annotateLDAPObjectWriteError(err, "create computer account", "CN=HOST,CN=Computers,DC=example,DC=com", []string{"HOST/host", "HOST/host.example.com"}, nil, "DC=example,DC=com", false)
	if wrapped == nil {
		t.Fatalf("expected wrapped error")
	}
	msg := wrapped.Error()
	if !strings.Contains(msg, "servicePrincipalName") {
		t.Fatalf("wrapped error should mention servicePrincipalName: %q", msg)
	}
	if !strings.Contains(msg, "HOST/host.example.com") {
		t.Fatalf("wrapped error should include attempted SPNs: %q", msg)
	}
}

func TestAnnotateLDAPObjectWriteError_EntryExists(t *testing.T) {
	err := &ldap.Error{ResultCode: ldap.LDAPResultEntryAlreadyExists, Err: errors.New("already exists")}
	wrapped := annotateLDAPObjectWriteError(err, "create computer account", "CN=HOST,CN=Computers,DC=example,DC=com", nil, nil, "DC=example,DC=com", false)
	if wrapped == nil {
		t.Fatalf("expected wrapped error")
	}
	if !strings.Contains(wrapped.Error(), "already exists in AD") {
		t.Fatalf("wrapped error should explain entry exists: %q", wrapped.Error())
	}
}

func TestFindObjectsWithSPNs_NilConnection(t *testing.T) {
	// Should handle nil connection gracefully
	result := findObjectsWithSPNs(nil, "DC=example,DC=com", []string{"HOST/server1"}, false)
	if result != "" {
		t.Fatalf("expected empty result for nil connection, got %q", result)
	}

	// Should handle empty SPN list
	result = findObjectsWithSPNs(nil, "DC=example,DC=com", []string{}, false)
	if result != "" {
		t.Fatalf("expected empty result for empty SPN list, got %q", result)
	}

	// Should handle empty baseDN
	result = findObjectsWithSPNs(nil, "", []string{"HOST/server1"}, false)
	if result != "" {
		t.Fatalf("expected empty result for empty baseDN, got %q", result)
	}
}

func TestBuildComputerSPNs_HostOnlyCanonical(t *testing.T) {
	spns := buildComputerSPNs("E1D-MAILGW1", "labd1-dmz-mailgw1.eu.example.com")
	if len(spns) != 2 {
		t.Fatalf("expected 2 SPNs, got %d: %#v", len(spns), spns)
	}
	if spns[0] != "host/labd1-dmz-mailgw1" {
		t.Fatalf("unexpected short host SPN: %q", spns[0])
	}
	if spns[1] != "host/labd1-dmz-mailgw1.eu.example.com" {
		t.Fatalf("unexpected fqdn SPN: %q", spns[1])
	}
}

func TestUniqueSPNsCaseInsensitive(t *testing.T) {
	got := uniqueSPNsCaseInsensitive([]string{
		"HOST/E1D-MAILGW1",
		"host/e1d-mailgw1",
		"host/labd1-dmz-mailgw1.eu.example.com",
		"HOST/labd1-dmz-mailgw1.eu.example.com",
	})
	if len(got) != 2 {
		t.Fatalf("expected 2 unique SPNs, got %d: %#v", len(got), got)
	}
	if got[0] != "host/e1d-mailgw1" {
		t.Fatalf("unexpected first SPN: %q", got[0])
	}
	if got[1] != "host/labd1-dmz-mailgw1.eu.example.com" {
		t.Fatalf("unexpected second SPN: %q", got[1])
	}
}

func testCAPEM(t *testing.T) string {
	t.Helper()

	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: "adbind-test-ca",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
