package join

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func TestDeleteSPNFromComputer(t *testing.T) {
	t.Parallel()

	absent := ldap.NewError(ldap.LDAPResultNoSuchAttribute, errors.New("fixture absent attribute"))
	rejected := ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("fixture access denied"))
	transport := errors.New("fixture transport failure")
	for _, tt := range []struct {
		name    string
		reply   error
		wantErr error
		removed bool
	}{
		{name: "applied", removed: true},
		{name: "bare absent", reply: absent},
		{name: "wrapped absent", reply: fmt.Errorf("operation: %w", errors.Join(nil, absent))},
		{name: "canceled with absent reply", reply: errors.Join(context.Canceled, absent), wantErr: context.Canceled},
		{name: "expired with absent reply", reply: errors.Join(context.DeadlineExceeded, absent), wantErr: context.DeadlineExceeded},
		{name: "unrelated LDAP rejection", reply: errors.Join(nil, rejected), wantErr: rejected},
		{name: "transport failure", reply: transport, wantErr: transport},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			directory := &testComputerDirectory{writeError: tt.reply}
			removed, err := deleteSPNFromComputer(directory, "CN=fixture", "HTTP/fixture.example.com")
			if removed != tt.removed || !errors.Is(err, tt.wantErr) {
				t.Fatalf("delete = (%t, %v), want (%t, cause %v)", removed, err, tt.removed, tt.wantErr)
			}
			if tt.wantErr != nil && !errors.Is(err, tt.reply) {
				t.Fatalf("delete discarded original error chain: %v", err)
			}
			if len(directory.modifies) != 1 || len(directory.searches) != 0 {
				t.Fatalf("got %d modifies and %d searches, want one modify and no searches", len(directory.modifies), len(directory.searches))
			}
		})
	}
}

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
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry machine aes256: %v", err)
	}
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 3, 17); err != nil {
		t.Fatalf("AddEntry machine aes128: %v", err)
	}
	if err := kt.AddEntry("host/host1", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 3, 18); err != nil {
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
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry machine: %v", err)
	}
	if err := kt.AddEntry("HTTP/web01.example.com", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry http: %v", err)
	}
	if err := kt.AddEntry("host/web01.example.com", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 3, 17); err != nil {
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
	if err := kt.AddEntry("HOST1$", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry machine: %v", err)
	}
	if err := kt.AddEntry("HTTP/web01.example.com", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 3, 18); err != nil {
		t.Fatalf("AddEntry http: %v", err)
	}
	data, err := kt.Marshal()
	if err != nil {
		t.Fatalf("Marshal keytab: %v", err)
	}
	if writeErr := os.WriteFile(keytabPath, data, 0o600); writeErr != nil {
		t.Fatalf("Write keytab: %v", writeErr)
	}

	removed, err := removeSPNFromKeytab(keytabPath, "EXAMPLE.COM", "HTTP/web01.example.com")
	if assertWindowsSPNRefusal(t, keytabPath, data, removed, err) {
		return
	}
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

func TestAddSPNToKeytabPreservesKeysAndKVNO(t *testing.T) {
	keytabPath := filepath.Join(t.TempDir(), "krb5.keytab")
	original := keytab.New()
	for _, enctype := range []int32{18, 17} {
		if addErr := original.AddEntry("HOST1$", "EXAMPLE.COM", []byte("pw"), time.Unix(10, 0).UTC(), 263, enctype); addErr != nil {
			t.Fatal(addErr)
		}
	}
	data, err := original.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if writeFileErr := os.WriteFile(keytabPath, data, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	added, err := addSPNToKeytab(keytabPath, "EXAMPLE.COM", "HOST1$", "HTTP/web01.example.com")
	if assertWindowsSPNRefusal(t, keytabPath, data, added, err) {
		return
	}
	if err != nil || !added {
		t.Fatalf("add SPN = %v, %v", added, err)
	}
	reloaded, err := keytab.Load(keytabPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Entries) != 4 {
		t.Fatalf("entries = %d, want 4", len(reloaded.Entries))
	}
	for index, source := range original.Entries {
		clone := reloaded.Entries[index+2]
		if clone.KVNO != 263 || !reflect.DeepEqual(clone.Key, source.Key) ||
			clone.Principal.Realm != "EXAMPLE.COM" ||
			!reflect.DeepEqual(clone.Principal.Components, []string{"HTTP", "web01.example.com"}) {
			t.Fatalf("cloned entry %d did not preserve key, KVNO, or target principal", index)
		}
	}
	added, err = addSPNToKeytab(keytabPath, "EXAMPLE.COM", "HOST1$", "HTTP/web01.example.com")
	if err != nil || added {
		t.Fatalf("repeat add SPN = %v, %v; want false, nil", added, err)
	}
}

func openJoinFixtureRoot(t *testing.T, dir string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Error(err)
		}
	})
	return root
}

func assertWindowsSPNRefusal(t *testing.T, path string, original []byte, changed bool, err error) bool {
	t.Helper()
	if runtime.GOOS != "windows" {
		return false
	}
	if changed || err == nil || !strings.Contains(err.Error(), "unavailable on Windows") {
		t.Fatalf("unsupported Linux host join operation was not refused: changed=%t err=%v", changed, err)
	}
	root := openJoinFixtureRoot(t, filepath.Dir(path))
	active, readErr := root.ReadFile(filepath.Base(path))
	if readErr != nil || !bytes.Equal(active, original) {
		t.Fatalf("refused operation modified its active keytab: %v", readErr)
	}
	return true
}

type fakeADSPNQuerier struct {
	rootEntries     []adldap.Entry
	computerEntries []adldap.Entry
	rootErr         error
	computerErr     error
}

func (f fakeADSPNQuerier) Query(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
	if req.BaseDN == "" && req.Scope == adldap.ScopeBaseObject {
		return f.rootEntries, f.rootErr
	}
	return f.computerEntries, f.computerErr
}

func TestResolveListSPNSources(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		opts       ListSPNOptions
		wantAD     bool
		wantKeytab bool
	}{
		{opts: ListSPNOptions{}, wantAD: true, wantKeytab: true},
		{opts: ListSPNOptions{CheckAD: true}, wantAD: true, wantKeytab: false},
		{opts: ListSPNOptions{CheckKeytab: true}, wantAD: false, wantKeytab: true},
		{opts: ListSPNOptions{CheckAD: true, CheckKeytab: true}, wantAD: true, wantKeytab: true},
	} {
		gotAD, gotKeytab := resolveListSPNSources(tc.opts)
		if gotAD != tc.wantAD || gotKeytab != tc.wantKeytab {
			t.Fatalf("resolveListSPNSources(%+v) = (%t, %t), want (%t, %t)", tc.opts, gotAD, gotKeytab, tc.wantAD, tc.wantKeytab)
		}
	}
}

func TestQueryMachineSPNsFromClient(t *testing.T) {
	t.Parallel()

	rootEntry := adldap.Entry{
		Attributes: []adldap.Attribute{
			{Name: schema.RootDSEDefaultNamingContext, Values: [][]byte{[]byte("DC=example,DC=com")}},
		},
	}
	computerEntry := adldap.Entry{
		DN: "CN=HOST1,CN=Computers,DC=example,DC=com",
		Attributes: []adldap.Attribute{
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("HOST1$")}},
			{Name: "servicePrincipalName", Values: [][]byte{
				[]byte("HTTP/host1.example.com"),
				[]byte("HOST/host1.example.com"),
				[]byte("HTTP/host1.example.com"),
				[]byte("  "),
			}},
		},
	}

	dn, spns, err := queryMachineSPNsFromClient(t.Context(), fakeADSPNQuerier{
		rootEntries:     []adldap.Entry{rootEntry},
		computerEntries: []adldap.Entry{computerEntry},
	}, "example.com", "HOST1$")
	if err != nil {
		t.Fatalf("queryMachineSPNsFromClient() error = %v", err)
	}
	if dn != computerEntry.DN {
		t.Fatalf("dn = %q, want %q", dn, computerEntry.DN)
	}
	want := []string{"HOST/host1.example.com", "HTTP/host1.example.com"}
	if !reflect.DeepEqual(spns, want) {
		t.Fatalf("spns = %#v, want %#v", spns, want)
	}

	if _, _, err := queryMachineSPNsFromClient(t.Context(), fakeADSPNQuerier{
		rootEntries: []adldap.Entry{rootEntry},
	}, "example.com", "HOST1$"); err == nil {
		t.Fatal("expected error when computer account is missing in AD")
	}

	if _, _, err := queryMachineSPNsFromClient(t.Context(), fakeADSPNQuerier{
		rootEntries:     []adldap.Entry{rootEntry},
		computerEntries: []adldap.Entry{computerEntry, computerEntry},
	}, "example.com", "HOST1$"); err == nil {
		t.Fatal("expected error when computer account is ambiguous in AD")
	}

	if _, _, err := queryMachineSPNsFromClient(t.Context(), fakeADSPNQuerier{
		rootEntries: []adldap.Entry{{
			Attributes: []adldap.Attribute{
				{Name: schema.RootDSEDefaultNamingContext, Values: [][]byte{[]byte("DC=other,DC=com")}},
			},
		}},
		computerEntries: []adldap.Entry{computerEntry},
	}, "example.com", "HOST1$"); err == nil {
		t.Fatal("expected error when rootDSE naming context does not match joined domain")
	}
}
