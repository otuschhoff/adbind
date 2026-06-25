package join

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"
	"github.com/jcmturner/gokrb5/v8/types"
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
	if err := os.WriteFile(keytabPath, data, 0600); err != nil {
		t.Fatalf("WriteFile existing keytab: %v", err)
	}

	opts := &resolvedOptions{
		Realm:            "EXAMPLE.COM",
		ComputerPassword: "newpass",
		KeytabPath:       keytabPath,
		KeytabPrincipals: buildKeytabPrincipals("host1", "host1.example.com"),
	}

	mergedBytes, err := buildMergedKeytab(opts, 7)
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
	if _, kvno, err := merged.GetEncryptionKey(types.PrincipalName{NameString: []string{"HOST1$"}}, "EXAMPLE.COM", 7, 18); err != nil {
		t.Fatalf("GetEncryptionKey HOST1$ kvno 7 aes256: %v", err)
	} else if kvno != 7 {
		t.Fatalf("GetEncryptionKey kvno = %d, want 7", kvno)
	}
}
