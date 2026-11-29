package domain

import (
	"context"
	"errors"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/persist"
)

func TestCompleteInventoryNeverPromotesPartialResidentCache(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"),
		posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001"))
	if err := d.idx.SetListUsersRefreshedAt(time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := d.idx.SetListGroupsRefreshedAt(time.Now()); err != nil {
		t.Fatal(err)
	}
	if rows, err := d.ListPOSIXUsers(); err != nil || len(rows) != 1 {
		t.Fatal("legacy fixture", rows, err)
	}
	if rows, err := d.CompletePOSIXUsers(); rows != nil || err == nil {
		t.Fatal("resident users became complete/EOF", rows, err)
	}
	if rows, err := d.CompletePOSIXGroups(); rows != nil || err == nil {
		t.Fatal("resident groups became complete/EOF", rows, err)
	}
}

func TestEnumerationSnapshotRejectsDeletedEvictedExpiredAndReplacedSources(t *testing.T) {
	for _, scenario := range []string{"delete", "eviction", "attribute-expiry", "store-replacement", "raw-write"} {
		t.Run(scenario, func(t *testing.T) {
			policy := ldapcache.CurrentPolicy()
			t.Cleanup(func() {
				if err := ldapcache.ConfigurePolicy(policy); err != nil {
					t.Error(err)
				}
			})
			if scenario == "eviction" {
				bounded := policy
				bounded.MaxEntries = 1
				if err := ldapcache.ConfigurePolicy(bounded); err != nil {
					t.Fatal(err)
				}
			}
			entry := posixEntry("alice", "user", "20001", "21001", querytest.SID+"-1000")
			d := identityDomain(t, entry)
			var expiry time.Time
			if scenario == "attribute-expiry" {
				record, found, err := ldapcache.LoadObjectRecordByDN(entry.DN)
				if err != nil || !found {
					t.Fatal("missing source", err)
				}
				expiry = time.Now().Add(500 * time.Millisecond)
				record.AttributeExpiry["uidnumber"] = expiry
				if err := d.identityStore().SetJSONWithExpiry("ldap:obj:v2:example.test:cn=alice,dc=example,dc=test", &record, record.ExpiresAt); err != nil {
					t.Fatal(err)
				}
			}
			_, fixture := querytest.New(t)
			fixture.Users = fixture.Users[:1]
			service, err := identityquery.New([]identityquery.Scope{{
				DNSName: "example.test", Checkpoint: d.QueryCheckpoint,
				Open: func(ctx context.Context) (identityquery.Backend, func() error) {
					scoped := *fixture
					scoped.Context = ctx
					return &scoped, d.WithContext(ctx).QueryFence()
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(service.Retire)
			lease, err := service.Enumerate(t.Context(), identityquery.EnumerationEncoder{User: func(context.Context, *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
				return identityquery.EnumerationRecord{Data: []byte("alice")}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer lease.Close()
			switch scenario {
			case "delete":
				err = (ldapcache.Writer{}).DeleteRecord(entry.DN)
			case "eviction":
				err = (ldapcache.Writer{}).SaveProjectedEntry("dc.example.test", posixEntry("bob", "user", "20002", "21001", querytest.SID+"-1001"), []string{"*"})
				if _, found, lookupErr := ldapcache.LoadObjectRecordByDN(entry.DN); lookupErr != nil || found {
					t.Fatal("control did not evict source", found, lookupErr)
				}
			case "attribute-expiry":
				revision := d.identityStore().Revision()
				time.Sleep(time.Until(expiry))
				if revision != d.identityStore().Revision() {
					t.Fatal("expiry control unexpectedly changed store revision")
				}
			case "store-replacement":
				if err = persist.CloseGlobal(); err == nil {
					_, err = persist.InitializeGlobal(t.TempDir())
				}
			case "raw-write":
				err = d.identityStore().SetJSON("source-revision-control", true)
			}
			if err != nil {
				t.Fatal(err)
			}
			if rows, err := lease.Page(t.Context(), service, 1, 100); rows != nil || identityquery.CodeOf(err) != identityquery.Busy {
				t.Fatal("stale source served rows/EOF", rows, err)
			}
			if lease.AccountedBytes() != 0 {
				t.Fatal("invalid source retained snapshot bytes")
			}
		})
	}
}

func TestEnumerationCheckpointDoesNotRetainRequestAndFencesPolicyChanges(t *testing.T) {
	d := identityDomain(t, posixEntry("alice", "user", "1001", "2001", "S-1-5-21-5-7-6-1001"))
	ctx, cancel := context.WithCancel(t.Context())
	check, err := d.QueryCheckpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := check(t.Context()); err != nil {
		t.Fatal("checkpoint retained request context", err)
	}
	ldapcache.InvalidateQueries()
	if err := check(t.Context()); !errors.Is(err, ldapattr.ErrIdentityChanged) {
		t.Fatal("source invalidation not fenced", err)
	}
}

type completeReadBackend struct {
	*querytest.Backend
	domain *Domain
}

func (b completeReadBackend) CompletePOSIXUsers() ([]*ldapattr.UserInfo, error) {
	return b.domain.CompletePOSIXUsers()
}

func (b completeReadBackend) GetUserByUID(id uint32) (*ldapattr.UserInfo, error) {
	return b.domain.GetUserByUID(id)
}

func TestCompleteInventoryColdReadThroughCanPublishStableSnapshot(t *testing.T) {
	d := identityDomain(t)
	entry := posixEntry("alice", "user", "20001", "21001", querytest.SID+"-1000")
	entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "displayName", Values: []string{"Fresh authoritative census"}})
	wire := ldaptest.Start(t, "127.0.0.1", func(packet *ber.Packet) []byte {
		if packet.Children[1].Tag == ldap.ApplicationBindRequest {
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, 0)
		}
		return ldaptest.Search(packet, entry)
	})
	client, err := ldapclient.NewADClientContext(t.Context(), ldapclient.Config{
		Server: wire.URL, Trust: wire.Trust, Dialer: wire,
		BaseDN: "DC=example,DC=test", Isolated: true, AllowAnonymousRootBind: true, PageSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	d.dcClients["dc.example.test"] = client
	_, fixture := querytest.New(t)
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Checkpoint: d.QueryCheckpoint,
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			scoped := *fixture
			scoped.Context = ctx
			view := d.WithContext(ctx)
			return completeReadBackend{&scoped, view}, view.QueryFence()
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	lease, err := service.Enumerate(t.Context(), identityquery.EnumerationEncoder{User: func(_ context.Context, user *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
		return identityquery.EnumerationRecord{Data: []byte(user.Gecos)}, nil
	}})
	if err != nil {
		t.Fatal("cold authoritative enumeration did not stabilize", err)
	}
	defer lease.Close()
	rows, err := lease.Page(t.Context(), service, 1, 100)
	if err != nil || len(rows) != 1 || string(rows[0].Data) != "Fresh authoritative census" {
		t.Fatal(rows, err)
	}
}
