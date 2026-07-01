package join

import (
	"os"
	"path/filepath"
	"reflect"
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

func TestCollectSPNPrincipals(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", "pw", time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry machine: %v", err)
	}
	if err := kt.AddEntry("HTTP/web01.example.com", "EXAMPLE.COM", "pw", time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry http: %v", err)
	}
	if err := kt.AddEntry("host/web01.example.com", "EXAMPLE.COM", "pw", time.Unix(10, 0).UTC(), 3, 17); err != nil {
		t.Fatalf("AddEntry host: %v", err)
	}

	got := collectSPNPrincipals(kt)
	want := []string{"HTTP/web01.example.com@EXAMPLE.COM", "host/web01.example.com@EXAMPLE.COM"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("collectSPNPrincipals = %#v, want %#v", got, want)
	}
}

func TestRemoveSPNFromKeytab(t *testing.T) {
	tmpDir := t.TempDir()
	keytabPath := filepath.Join(tmpDir, "krb5.keytab")

	kt := keytab.New()
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", "pw", time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry machine: %v", err)
	}
	if err := kt.AddEntry("HTTP/web01.example.com", "EXAMPLE.COM", "pw", time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry http: %v", err)
	}
	data, err := kt.Marshal()
	if err != nil {
		t.Fatalf("Marshal keytab: %v", err)
	}
	if err := os.WriteFile(keytabPath, data, 0600); err != nil {
		t.Fatalf("Write keytab: %v", err)
	}

	removed, err := removeSPNFromKeytab(keytabPath, "EXAMPLE.COM", "HTTP/web01.example.com")
	if err != nil {
		t.Fatalf("removeSPNFromKeytab returned error: %v", err)
	}
	if !removed {
		t.Fatalf("expected removeSPNFromKeytab to remove entries")
	}

	reloaded, err := keytab.Load(keytabPath)
	if err != nil {
		t.Fatalf("Load keytab: %v", err)
	}
	if keytabContainsPrincipal(reloaded, "EXAMPLE.COM", []string{"HTTP", "web01.example.com"}) {
		t.Fatalf("expected HTTP/web01.example.com principal to be removed")
	}
	if !keytabContainsPrincipal(reloaded, "EXAMPLE.COM", []string{"HOST1$"}) {
		t.Fatalf("expected machine principal to stay in keytab")
	}

	removed, err = removeSPNFromKeytab(keytabPath, "EXAMPLE.COM", "HTTP/web01.example.com")
	if err != nil {
		t.Fatalf("second removeSPNFromKeytab returned error: %v", err)
	}
	if removed {
		t.Fatalf("expected second removeSPNFromKeytab call to be idempotent")
	}
}
