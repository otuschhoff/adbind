package ldapclient

import (
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/ldap/v3"
)

func TestCompleteUserInventoryDropsPartialPageAndKeepsLDAPCause(t *testing.T) {
	contractHostTrust(t)
	var pages atomic.Int32
	client := contractReadClient(t, func(packet *ber.Packet) []byte {
		if pages.Add(1) == 1 {
			next := ldap.NewControlPaging(2)
			next.SetCookie([]byte("next"))
			return ldaptest.SearchWithControls(packet, []ldap.Control{next}, ldap.NewEntry("CN=partial,"+contractBaseDN, nil))
		}
		return ldaptest.Result(packet, ldap.ApplicationSearchResultDone, ldap.LDAPResultBusy)
	})
	users, err := client.WithContext(t.Context()).CompletePOSIXUsers(4096, 512<<10)
	if pages.Load() != 2 || users != nil || !ldap.IsErrorWithCode(err, ldap.LDAPResultBusy) {
		t.Fatalf("got users=%v, err=%v; want no partial inventory and LDAP busy", users, err)
	}
}

func TestCompleteInventoryDoesNotInvalidateItselfOrPersistPartialCoverage(t *testing.T) {
	contractHostTrust(t)
	stores := new(persist.Owner)
	if _, err := stores.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := stores.Close(); err != nil {
			t.Error(err)
		}
	})
	client := contractReadClient(t, func(packet *ber.Packet) []byte { return contractReadResponse(t, packet) })
	client.cacheWriter = ldapcache.Writer{State: ldapcache.NewState(nil, stores)}
	revision, query := stores.Active().Revision(), client.LDAPCacheState().QueryRevision()
	for range 2 {
		users, err := client.WithContext(t.Context()).CompletePOSIXUsers(4096, 512<<10)
		if err != nil || len(users) != 1 || users[0].UID != 65536 {
			t.Fatal(users, err)
		}
		groups, err := client.WithContext(t.Context()).CompletePOSIXGroups(4096, 512<<10)
		if err != nil || len(groups) != 1 || groups[0].GID != 65537 {
			t.Fatal(groups, err)
		}
	}
	if revision != stores.Active().Revision() || query != client.LDAPCacheState().QueryRevision() {
		t.Fatal("complete inventory populated optional persistence and invalidated itself")
	}
}
