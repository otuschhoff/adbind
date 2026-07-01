package join

import (
	"testing"
	"time"

	"github.com/jcmturner/gokrb5/v8/keytab"
)

func TestParseSPNKeytabPrincipal(t *testing.T) {
	principal, realm := parseSPNKeytabPrincipal("HTTP/web01.example.com", "EXAMPLE.COM")
	if principal != "HTTP/web01.example.com" {
		t.Fatalf("principal = %q, want %q", principal, "HTTP/web01.example.com")
	}
	if realm != "EXAMPLE.COM" {
		t.Fatalf("realm = %q, want %q", realm, "EXAMPLE.COM")
	}

	principal, realm = parseSPNKeytabPrincipal("HTTP/web01.example.com@OTHER.REALM", "EXAMPLE.COM")
	if principal != "HTTP/web01.example.com" {
		t.Fatalf("principal with explicit realm = %q", principal)
	}
	if realm != "OTHER.REALM" {
		t.Fatalf("realm override = %q, want %q", realm, "OTHER.REALM")
	}
}

func TestSplitPrincipal(t *testing.T) {
	user, realm, err := splitPrincipal("HOST1$@EXAMPLE.COM")
	if err != nil {
		t.Fatalf("splitPrincipal returned error: %v", err)
	}
	if user != "HOST1$" || realm != "EXAMPLE.COM" {
		t.Fatalf("splitPrincipal got (%q,%q), want (%q,%q)", user, realm, "HOST1$", "EXAMPLE.COM")
	}

	if _, _, err := splitPrincipal("invalid-principal"); err == nil {
		t.Fatalf("expected error for malformed principal")
	}
}

func TestSelectMachineEntryIndexesAndContains(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", "pw", time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry machine aes256: %v", err)
	}
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", "pw", time.Unix(10, 0).UTC(), 3, 17); err != nil {
		t.Fatalf("AddEntry machine aes128: %v", err)
	}
	if err := kt.AddEntry("host/host1", "EXAMPLE.COM", "pw", time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry service: %v", err)
	}

	indexes := selectMachineEntryIndexes(kt, "EXAMPLE.COM", "HOST1$")
	if len(indexes) != 2 {
		t.Fatalf("selectMachineEntryIndexes len = %d, want 2", len(indexes))
	}

	if !keytabContainsPrincipal(kt, "EXAMPLE.COM", []string{"host", "host1"}) {
		t.Fatalf("expected keytab to contain host/host1 principal")
	}
	if keytabContainsPrincipal(kt, "EXAMPLE.COM", []string{"HTTP", "host1"}) {
		t.Fatalf("did not expect keytab to contain HTTP/host1 principal")
	}
}