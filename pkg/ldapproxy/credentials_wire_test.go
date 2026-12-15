package ldapproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

func TestCredentialsWireHundredChecksNoNewSubmissionsPersistenceOrMachineRights(t *testing.T) {
	b, a, clock, _ := credentialFixture(t)
	var submissions, searches atomic.Int32
	secret := rand.Text()
	dc := ldaptest.Start(nil, t, "dc.example.test", func(packet *ber.Packet) []byte {
		tag := packet.Children[1].Tag
		if tag == ldap.ApplicationBindRequest {
			submissions.Add(1)
			_, password, err := ldaptest.BindPassword(packet)
			if err != nil {
				t.Error(err)
			}
			code := uint16(0)
			if string(password) != secret {
				code = 49
			}
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, code)
		}
		if tag == ldap.ApplicationSearchRequest {
			searches.Add(1)
			return ldaptest.Search(packet, ldap.NewEntry("CN=user,DC=example,DC=test", map[string][]string{"cn": {"user"}}))
		}
		return nil
	})
	b.resolveIdentity = func(context.Context, string) (string, string, error) {
		return "domain:SID", "CN=user,DC=example,DC=test", nil
	}
	b.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
		return []bindCandidate{{dc: "dc.example.test", bind: func(ctx context.Context, identity, dn string, password []byte) (readSession, error) {
			session, err := ldapclient.BindProxyUser(ctx, nil, ldapclient.Config{Server: dc.URL, Trust: dc.Trust, Dialer: dc}, identity, dn, password)
			if err != nil {
				return nil, err
			}
			return session, nil
		}}}, 0, nil
	}
	b.machine = func() ([]readSession, error) {
		t.Error("machine rights acquired")
		return nil, errors.New("machine authority forbidden")
	}
	directory := filepath.Join(t.TempDir(), "private")
	server, err := PrepareWithBackend(nil, config.EffectiveListener{Address: "127.0.0.1", Transports: []string{"tcp"}, TrustedLocal: true},
		config.EffectiveLDAPProxy{SearchBases: []string{"DC=example,DC=test"}, AllowedAttributes: []string{"cn"}, CacheEnabled: true, Auth: a.policy},
		directory, netutil.Limits{IOTimeout: 2 * time.Second, RequestTimeout: time.Second, ShutdownTimeout: time.Second}, b)
	if err != nil {
		t.Fatal(err)
	}
	before := credentialDiskSnapshot(t, directory)
	client := dial(t, fixture(t, server))
	if bindErr := client.Bind("user@example.test", secret); bindErr != nil {
		t.Fatal(bindErr)
	}
	waitCache(t, func() bool { return b.AuthSnapshot().Active == 0 })
	if _, searchErr := client.Search(search("DC=example,DC=test", "(cn=*)", "cn")); searchErr != nil {
		t.Fatal(searchErr)
	}
	for range 100 {
		clock.advance(2 * time.Millisecond)
		if bindErr := client.Bind("user@example.test", secret); bindErr != nil {
			t.Fatal("permitted fresh Bind", bindErr)
		}
	}
	if _, searchErr := client.Search(search("DC=example,DC=test", "(cn=*)", "cn")); searchErr != nil {
		t.Fatal("cached identity query", searchErr)
	}
	if submissions.Load() != 1 || searches.Load() != 1 || b.CredentialSnapshot().Fresh != 100 || dc.PlainOperations.Load() != 0 {
		t.Fatal("wire gate failed", submissions.Load(), searches.Load(), b.CredentialSnapshot())
	}
	clock.advance(6 * time.Minute)
	b.credentialOutageState = func() bool { return true }
	if bindErr := client.Bind("user@example.test", secret); bindErr != nil || submissions.Load() != 1 {
		t.Fatal("verifier-only outage Bind submitted a password", bindErr, submissions.Load())
	}
	cold := search("DC=example,DC=test", "(cn=*)", "cn")
	cold.SizeLimit = 999
	if _, searchErr := client.Search(cold); !ldap.IsErrorWithCode(searchErr, 52) || !strings.Contains(searchErr.Error(), "live rebind required") {
		t.Fatal("verifier-only query miss did not request protected rebind", searchErr)
	}
	clock.advance(2 * time.Millisecond)
	if bindErr := client.Bind("user@example.test", secret); bindErr != nil || submissions.Load() != 2 {
		t.Fatal("requested rebind was answered from cache", bindErr, submissions.Load())
	}
	if _, searchErr := client.Search(cold); searchErr != nil || searches.Load() != 2 {
		t.Fatal("protected rebind did not restore user-only search", searchErr, searches.Load())
	}
	// A successful Bind can precede release of its account admission reservation.
	waitCache(t, func() bool { return b.AuthSnapshot().Active == 0 })
	clock.advance(2 * time.Millisecond)
	assertCode(t, client.Bind("user@example.test", "different-password"), 49)
	if _, searchErr := client.Search(search("DC=example,DC=test", "(cn=*)", "cn")); !ldap.IsErrorWithCode(searchErr, 50) {
		t.Fatal("failed rebind retained authority", searchErr)
	}
	after := credentialDiskSnapshot(t, directory)
	if len(before) != len(after) {
		t.Fatal("authentication created persistent state")
	}
	for name, contents := range after {
		if !bytes.Equal(before[name], contents) || bytes.Contains(contents, []byte(secret)) {
			t.Fatal("credential activity changed persistent state", name)
		}
	}
	stats, err := json.Marshal(struct {
		Auth        AuthStats
		Credentials CredentialStats
		Cache       CacheStats
	}{b.AuthSnapshot(), b.CredentialSnapshot(), b.CacheSnapshot()})
	if err != nil || bytes.Contains(stats, []byte(secret)) || bytes.Contains(stats, []byte("domain:SID")) {
		t.Fatal("exported status contained identity/password", err)
	}
}

func credentialDiskSnapshot(t *testing.T, directory string) map[string][]byte {
	t.Helper()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := root.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	files := make(map[string][]byte)
	err = fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		contents, err := root.ReadFile(path)
		if err == nil {
			files[filepath.Join(directory, filepath.FromSlash(path))] = contents
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}
