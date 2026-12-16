package kerberos

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/credentials"
	vendorkeytab "github.com/otuschhoff/gokrb5/v9/keytab"
)

func externalFixture(t *testing.T) (Options, *fixture, *credentials.CCache) {
	t.Helper()
	peer := &fixture{}
	owner, _ := fixtureOwner(t, nil, peer)
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if _, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test@EXAMPLE.TEST"); err != nil {
		t.Fatal(err)
	}
	var snapshot *credentials.CCache
	if err := lease.value.Use(t.Context(), func(value *client.Client) error {
		var err error
		snapshot, err = value.CCache()
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { credential.EraseCredentialExport(snapshot) })
	return Options{
		CCache: filepath.Join(t.TempDir(), "external.ccache"), SourceMethods: []Source{SourceCCache},
		KDCProvider: owner.options.KDCProvider, DialContext: peer.dial,
	}, peer, snapshot
}

func writeExternal(t *testing.T, path string, snapshot *credentials.CCache) []byte {
	t.Helper()
	body, err := snapshot.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	temporary := path + ".new"
	if err := os.WriteFile(temporary, body, 0o400); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// The external producer must clear Windows' read-only attribute to replace its own file.
		if err := os.Chmod(path, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if err := os.Rename(temporary, path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(body) })
	return body
}

func sourceOwner(t *testing.T, options Options) *Credentials {
	t.Helper()
	owner, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	return owner
}

func TestExternalCacheReadOnlyTicketsContextsAndReplacement(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	expected := writeExternal(t, options.CCache, snapshot)
	before := peer.requests.Load()
	owner := sourceOwner(t, options)
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	identity, err := lease.Identity()
	if err != nil || identity != (Identity{Source: SourceCCache, Principal: "MACHINE$@EXAMPLE.TEST", Realm: "EXAMPLE.TEST"}) {
		t.Fatal(identity, err)
	}
	if _, ticketErr := lease.ServiceTicket(t.Context(), "ldap/dc.example.test"); ticketErr != nil {
		t.Fatal(ticketErr)
	}
	gss, err := lease.NewSecurityContext(t.Context(), "ldap/dc.example.test")
	if err != nil {
		t.Fatal(err)
	}
	token, more, err := gss.InitSecContext("ldap/dc.example.test", nil)
	clear(token)
	if err != nil || !more {
		t.Fatal("cache-backed AP-REQ failed", more, err)
	}
	if deleteErr := gss.DeleteSecContext(); deleteErr != nil {
		t.Fatal(deleteErr)
	}
	if peer.requests.Load() != before {
		t.Fatal("cache acquisition/cached service/context performed a KDC exchange")
	}
	if _, ticketErr := lease.ServiceTicket(t.Context(), "host/new.example.test"); ticketErr != nil {
		t.Fatal("external TGT could not obtain an uncached service", ticketErr)
	}
	if peer.requests.Load() != before+1 {
		t.Fatal("uncached service did not use the composed TGS path")
	}
	actual, err := os.ReadFile(options.CCache)
	if err != nil || !bytes.Equal(actual, expected) {
		t.Fatal("borrowed external cache was modified", err)
	}
	snapshot.GetEntries()[0].EndTime = snapshot.GetEntries()[0].EndTime.Add(time.Minute)
	writeExternal(t, options.CCache, snapshot)
	fresh, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	fresh.Release()
	if _, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test"); !errors.Is(err, ErrCredentialsChanged) {
		t.Fatal("cache replacement did not retire old leases", err)
	}
	lease.Release()
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(options.CCache); err != nil {
		t.Fatal("Close destroyed the external cache", err)
	}
}

func TestServiceOnlyExternalCacheWithoutKDCProvider(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	serviceOnly := credentials.NewCCache(snapshot.GetClientPrincipalName(), snapshot.GetClientRealm())
	for _, entry := range snapshot.GetEntries() {
		if entry.Server.PrincipalName.NameString[0] == "ldap" {
			serviceOnly.AddCredential(entry)
		}
	}
	writeExternal(t, options.CCache, serviceOnly)
	options.KDCProvider, options.DialContext = nil, nil
	owner := sourceOwner(t, options)
	before := peer.requests.Load()
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	if _, err := lease.ServiceTicket(t.Context(), "ldap/dc.example.test"); err != nil {
		t.Fatal("service-only cache could not supply its cached ticket", err)
	}
	if _, err := lease.ServiceTicket(t.Context(), "host/uncached.example.test"); err == nil {
		t.Fatal("service-only cache obtained an uncached ticket without a TGT/provider")
	}
	if peer.requests.Load() != before {
		t.Fatal("service-only cache performed an AS or TGS exchange")
	}
}

func TestExternalCacheInitialFailuresRetryAndSuccessfulSelectionPins(t *testing.T) {
	options, peer, snapshot := externalFixture(t)
	writeExternal(t, options.CCache, snapshot)
	for _, source := range []Source{SourceAuto, SourceCCache} {
		t.Run(string(source), func(t *testing.T) {
			t.Setenv("KRB5CCNAME", "FILE:"+options.CCache)
			selected := options
			selected.CCache, selected.Source = "", source
			owner := sourceOwner(t, selected)
			lease, err := owner.Acquire(t.Context())
			if err != nil {
				t.Fatal(err)
			}

			lease.Release()
			t.Setenv("KRB5CCNAME", "DIR:/not-a-file-cache")
			lease, err = owner.Acquire(t.Context())
			if err != nil {
				t.Fatal("environment changed an already selected source", err)
			}
			lease.Release()
		})
	}
	before := peer.requests.Load()
	for _, name := range []string{"DIR:/tmp/cache", "MEMORY:cache", "FILE:relative", "FILE:/missing/cache"} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("KRB5CCNAME", name)
			selected := options
			selected.CCache = ""
			selected.Source = SourceCCache
			owner := sourceOwner(t, selected)
			if _, err := owner.Acquire(t.Context()); err == nil {
				t.Fatal("invalid present environment cache accepted")
			}
			t.Setenv("KRB5CCNAME", "FILE:"+options.CCache)
			lease, err := owner.Acquire(t.Context())
			if err != nil {
				t.Fatal("initial discovery failure prevented a repaired cache from being selected", err)
			}
			lease.Release()
		})
	}
	mismatch := options
	mismatch.Principal = "OTHER@EXAMPLE.TEST"
	if _, err := sourceOwner(t, mismatch).Acquire(t.Context()); err == nil {
		t.Fatal("cache default principal mismatch accepted")
	}
	for _, entry := range snapshot.GetEntries() {
		entry.EndTime = time.Now().Add(-time.Minute)
	}
	writeExternal(t, options.CCache, snapshot)
	if _, err := sourceOwner(t, options).Acquire(t.Context()); !errors.Is(err, ErrExpired) {
		t.Fatal("expired cache did not report expiry", err)
	}
	if peer.requests.Load() != before {
		t.Fatal("invalid cache fell back to a KDC/another source")
	}
	if runtime.GOOS != "windows" {
		owner := sourceOwner(t, Options{Source: SourceSSPI})
		if _, err := owner.Acquire(t.Context()); !errors.Is(err, ErrUnavailable) {
			t.Fatal("non-Windows SSPI did not fail explicitly", err)
		}
	}
}

func TestKeytabPrincipalDiscoveryAndApplicationSelection(t *testing.T) {
	for _, principal := range []string{"", "MACHINE$@EXAMPLE.TEST"} {
		peer := &fixture{}
		owner, path := fixtureOwner(t, func(options *Options) { options.Principal = principal }, peer)
		lease, err := owner.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		identity, err := lease.Identity()
		lease.Release()
		if err != nil || identity.Principal != "MACHINE$@EXAMPLE.TEST" {
			t.Fatal(identity, err)
		}
		kt, err := vendorkeytab.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if addErr := kt.AddEntry("OTHER", "EXAMPLE.TEST", []byte("synthetic other"), time.Now(), 1, 18); addErr != nil {
			t.Fatal(addErr)
		}
		body, err := kt.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		clear(body)
		for i := range kt.Entries {
			clear(kt.Entries[i].Key.KeyValue)
		}
		lease, err = owner.Acquire(t.Context())
		if err != nil {
			t.Fatal(err)
		} else {
			lease.Release()
		}
		if principal == "" {
			fresh := owner.options
			fresh.Source = SourceKeytab
			if unexpected, acquireErr := sourceOwner(t, fresh).Acquire(t.Context()); acquireErr == nil {
				unexpected.Release()
				t.Fatal("initial ambiguous keytab auto-discovery accepted")
			}
		}
		selected := owner.options
		selected.Principal = ""
		selected.Source = SourceKeytab
		selected.PrincipalSelector = func(_ context.Context, entries []keytab.EntryMetadata) (string, error) {
			if len(entries) < 2 {
				return "", errors.New("missing selector metadata")
			}
			entries[0].Components[0] = "detached selector input"
			return "MACHINE$@EXAMPLE.TEST", nil
		}
		lease, err = sourceOwner(t, selected).Acquire(t.Context())
		if err != nil {
			t.Fatal("application selection failed", err)
		}
		lease.Release()
		selected.PrincipalSelector = func(context.Context, []keytab.EntryMetadata) (string, error) { return "ABSENT@EXAMPLE.TEST", nil }
		if _, err := sourceOwner(t, selected).Acquire(t.Context()); err == nil || !strings.Contains(err.Error(), "absent") {
			t.Fatal("selector did not have to select an existing principal", err)
		}
	}
}
