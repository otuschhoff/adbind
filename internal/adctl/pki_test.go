package adctl

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pki"
	"github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/tblx"
)

func TestPKICommandStructure(t *testing.T) {
	root := newControlCommand(logging.NewStartupLogger(true))
	pkiCmd, _, err := root.Find([]string{"pki"})
	if err != nil || pkiCmd == nil || pkiCmd.Name() != "pki" {
		t.Fatalf("expected top-level 'pki' command, got (%v, %v)", pkiCmd, err)
	}

	for _, path := range [][]string{
		{"pki", "discover"},
		{"pki", "enroll"},
		{"pki", "wcce", "server-alive"},
		{"pki", "wcce", "ping"},
		{"pki", "wcce", "ca-info"},
		{"pki", "wcce", "ca-certs"},
		{"pki", "wcce", "crl"},
		{"pki", "wcce", "templates"},
		{"pki", "wcce", "enroll"},
		{"pki", "wcce", "retrieve"},
		{"pki", "icpr", "probe"},
		{"pki", "icpr", "enroll"},
		{"pki", "csra", "roles"},
		{"pki", "csra", "columns"},
		{"pki", "csra", "list"},
		{"pki", "csra", "approve"},
		{"pki", "csra", "deny"},
		{"pki", "csra", "revoke"},
		{"pki", "csra", "publish-crl"},
		{"pki", "ocspa", "ping"},
		{"pki", "ocspa", "roles"},
		{"pki", "ocspa", "prop"},
		{"pki", "xcep", "policies"},
	} {
		cmd, _, findErr := root.Find(path)
		if findErr != nil || cmd == nil || cmd.Name() != path[len(path)-1] {
			t.Fatalf("expected subcommand %v, got (%v, %v)", path, cmd, findErr)
		}
	}
}

func TestPKICCacheHasValidTGT(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

	cc := credentials.NewCCache(types.PrincipalName{NameString: []string{"alice"}}, "EXAMPLE.COM")
	if pkiCCacheHasValidTGT(cc, now) {
		t.Fatal("expected empty ccache to have no valid TGT")
	}

	expired := &credentials.Credential{
		Server: credentials.Principal{
			Realm:         "EXAMPLE.COM",
			PrincipalName: types.PrincipalName{NameString: []string{"krbtgt", "EXAMPLE.COM"}},
		},
		EndTime: now.Add(-time.Minute),
	}
	cc.AddCredential(expired)

	if pkiCCacheHasValidTGT(cc, now) {
		t.Fatal("expected expired TGT to return false")
	}

	valid := &credentials.Credential{
		Server: credentials.Principal{
			Realm:         "EXAMPLE.COM",
			PrincipalName: types.PrincipalName{NameString: []string{"krbtgt", "EXAMPLE.COM"}},
		},
		EndTime: now.Add(time.Hour),
	}
	cc.AddCredential(valid)

	if !pkiCCacheHasValidTGT(cc, now) {
		t.Fatal("expected unexpired TGT to return true")
	}
}

func TestPKISelectKeytabPrincipal(t *testing.T) {
	entries := []keytab.EntryMetadata{
		{Realm: "EXAMPLE.COM", Components: []string{"host", "web01.example.com"}, Enctype: 18},
		{Realm: "EXAMPLE.COM", Components: []string{"alice"}, Enctype: 18},
		{Realm: "EXAMPLE.COM", Components: []string{"WEB01$"}, Enctype: 18},
	}
	user, realm, err := selectPKIKeytabPrincipal(entries, "web01.example.com", "EXAMPLE.COM")
	if err != nil || user != "WEB01$" || realm != "EXAMPLE.COM" {
		t.Fatalf("got (%q, %q, %v), want (WEB01$, EXAMPLE.COM, nil)", user, realm, err)
	}
}

func TestPKINoPromptFailsWhenCCacheMissing(t *testing.T) {
	dir := t.TempDir()
	krbPath := filepath.Join(dir, "krb5.conf")
	if err := os.WriteFile(krbPath, []byte("[libdefaults]\n\tdefault_realm = EXAMPLE.COM\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KRB5CCNAME", filepath.Join(dir, "missing_ccache"))

	cfg := &pkiConfig{krb5Conf: krbPath, noPrompt: true}
	_, err := cfg.newKerberosClient(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--no-prompt") {
		t.Fatalf("expected --no-prompt error, got %v", err)
	}
	if !isPKIPasswordRetryable(messages.KRBError{ErrorCode: errorcode.KDC_ERR_PREAUTH_FAILED}) {
		t.Fatal("expected KDC_ERR_PREAUTH_FAILED to be retryable")
	}
	if _, _, err := (&pkiConfig{domain: "example.com"}).resolveInteractiveDomain(context.Background(), &config.Config{}); err != nil {
		t.Fatalf("resolveInteractiveDomain: %v", err)
	}
}

func TestBuildPKICSRAListRow(t *testing.T) {
	if got := pkiCSRAColumnHeader("Request.Disposition"); got != "RESULT" {
		t.Fatalf("pkiCSRAColumnHeader(Request.Disposition) = %q, want RESULT", got)
	}
	if got := pkiCSRAColumnHeader("CommonName"); got != "COMMONNAME" {
		t.Fatalf("pkiCSRAColumnHeader(CommonName) = %q, want COMMONNAME", got)
	}

	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	cols := []pki.CSRADatabaseColumn{
		{Name: "Request.Disposition"},
		{Name: "CommonName"},
		{Name: "NotBefore"},
		{Name: "NotAfter"},
		{Name: "CertificateTemplate"},
	}
	tmplMap := map[string]string{"1.3.6.1.4.1.311.21.8.1": "RDS_Cert"}

	activeRow := buildPKICSRAListRow(cols, []any{
		int32(20),
		"web01.example.com",
		time.Date(2026, 12, 10, 9, 5, 0, 0, time.UTC),
		time.Date(2027, 1, 15, 8, 30, 0, 0, time.UTC),
		"1.3.6.1.4.1.311.21.8.1",
	}, tmplMap, now)

	issuedCell, ok := activeRow[0].(tblx.Cell)
	if !ok || issuedCell.Text != "Issued (20)" || issuedCell.Tone != tblx.ToneSuccess {
		t.Fatalf("activeRow[0] = %#v, want Issued (20) with ToneSuccess", activeRow[0])
	}
	if activeRow[1] != "web01.example.com" || activeRow[2] != "09:05" || activeRow[3] != "2027-01-15" || activeRow[4] != "RDS_Cert" {
		t.Fatalf("unexpected activeRow: %#v", activeRow)
	}

	deniedRow := buildPKICSRAListRow(cols, []any{
		int32(31),
		"bad.example.com",
		nil,
		nil,
		"1.3.6.1.4.1.311.21.8.1",
	}, tmplMap, now)
	deniedCell, ok := deniedRow[0].(tblx.Cell)
	if !ok || deniedCell.Text != "Denied (31)" || deniedCell.Tone != tblx.ToneCritical {
		t.Fatalf("deniedRow[0] = %#v, want Denied (31) with ToneCritical", deniedRow[0])
	}

	expiredRow := buildPKICSRAListRow(cols, []any{
		int32(20),
		"old.example.com",
		time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		"1.3.6.1.4.1.311.21.8.1",
	}, tmplMap, now)
	for i, cell := range expiredRow {
		c, ok := cell.(tblx.Cell)
		if !ok || c.Tone != tblx.ToneMuted {
			t.Fatalf("expiredRow[%d] = %#v, want ToneMuted", i, cell)
		}
	}
}
