//go:build linux

package domain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

type nativeMembershipDomainBackend struct{ *Domain }

func (b nativeMembershipDomainBackend) GetUserByName(name string) (*ldapattr.UserInfo, error) {
	return b.GetUser(name)
}

func (b nativeMembershipDomainBackend) GetGroupByName(name string) (*ldapattr.GroupInfo, error) {
	return b.GetGroup(name)
}

func (b nativeMembershipDomainBackend) GetDomainSID() (string, error) {
	sid, err := b.Domain.GetDomainSID()
	return string(sid), err
}

func nativeMembershipFilterMatches(entry *ldap.Entry, filter *ber.Packet) bool {
	if filter.Tag == ldap.FilterAnd {
		for _, child := range filter.Children {
			if !nativeMembershipFilterMatches(entry, child) {
				return false
			}
		}
		return true
	}
	if filter.Tag == ldap.FilterOr {
		for _, child := range filter.Children {
			if nativeMembershipFilterMatches(entry, child) {
				return true
			}
		}
	}
	if filter.Tag == ldap.FilterNot {
		return !nativeMembershipFilterMatches(entry, filter.Children[0])
	}
	if filter.Tag == ldap.FilterPresent {
		return len(entry.GetEqualFoldAttributeValues(filter.Data.String())) != 0
	}
	if filter.Tag == ldap.FilterEqualityMatch {
		attribute, ok := filter.Children[0].Value.(string)
		if !ok {
			return false
		}
		expected, ok := filter.Children[1].Value.(string)
		if !ok {
			return false
		}
		for _, value := range entry.GetEqualFoldAttributeValues(attribute) {
			if strings.EqualFold(value, expected) {
				return true
			}
		}
	}
	return false
}

func TestNativeMembershipAtomicSharedServiceStabilizesWithoutCensusCacheWrites(t *testing.T) {
	const domainSID = "S-1-5-21-5-7-6"
	alice := posixEntry("alice", "user", "20001", "21001", domainSID+"-1000")
	bob := posixEntry("bob", "user", "20002", "21001", domainSID+"-1001")
	primary := posixEntry("primary", "group", "", "21001", domainSID+"-2000")
	alias := posixEntry("alias", "group", "", "21002", domainSID+"-2001")
	nested := posixEntry("nested", "group", "", "", domainSID+"-2002")
	alice.Attributes = append(alice.Attributes,
		&ldap.EntryAttribute{Name: "primaryGroupID", Values: []string{"2000"}},
		&ldap.EntryAttribute{Name: "tokenGroups", Values: []string{domainSID + "-2002", domainSID + "-2001"}})
	bob.Attributes = append(bob.Attributes, &ldap.EntryAttribute{Name: "primaryGroupID", Values: []string{"2002"}})
	primary.Attributes = append(primary.Attributes, &ldap.EntryAttribute{Name: "groupType", Values: []string{"-2147483646"}})
	alias.Attributes = append(alias.Attributes,
		&ldap.EntryAttribute{Name: "groupType", Values: []string{"-2147483644"}},
		&ldap.EntryAttribute{Name: "member", Values: []string{nested.DN}})
	nested.Attributes = append(nested.Attributes,
		&ldap.EntryAttribute{Name: "groupType", Values: []string{"-2147483646"}},
		&ldap.EntryAttribute{Name: "member", Values: []string{alice.DN}})
	root := ldap.NewEntry(nativeMemberBase, map[string][]string{
		"objectClass": {"domainDNS"}, "objectSid": {domainSID}, "netBIOSName": {"EXAMPLE"},
	})
	entries := []*ldap.Entry{root, alice, bob, primary, alias, nested}
	stores := new(persist.Owner)
	if _, err := stores.Open(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeFixtureStore(t, stores) })
	for _, entry := range entries {
		if err := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
			t.Fatal(err)
		}
	}
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte("synthetic-atomic-membership-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	dir := filepath.Join(t.TempDir(), "keytabs")
	if mkdirErr := os.Mkdir(dir, 0o700); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	path := filepath.Join(dir, "machine.keytab")
	if writeErr := os.WriteFile(path, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	var reads atomic.Int32
	var invalidate atomic.Bool
	cacheState := ldapcache.NewState(nil, stores)
	server := ldaptest.StartMachine(nil, t, kt, func(packet *ber.Packet, identity string) []byte {
		if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		if identity != "machine" {
			t.Error("membership operation used a non-machine identity")
		}
		reads.Add(1)
		if invalidate.Load() {
			cacheState.InvalidateQueries()
		}
		operation := packet.Children[1]
		base, ok := operation.Children[0].Value.(string)
		if !ok {
			t.Error("membership request base was not a string")
			return nil
		}
		filter, filterErr := ldap.DecompileFilter(operation.Children[6])
		if filterErr != nil {
			t.Error(filterErr)
		}
		var selected []*ldap.Entry
		for _, entry := range entries {
			scope, ok := operation.Children[1].Value.(int64)
			if !ok {
				t.Error("membership request scope was not an integer")
				return nil
			}
			if scope == ldap.ScopeBaseObject && !strings.EqualFold(base, entry.DN) {
				continue
			}
			if strings.Contains(filter, "(groupType:") {
				if entry == alias && strings.Contains(filter, "(member="+ldap.EscapeFilter(nested.DN)+")") {
					selected = append(selected, entry)
				}
			} else if nativeMembershipFilterMatches(entry, operation.Children[6]) {
				selected = append(selected, entry)
			}
		}
		if strings.Contains(filter, "(primaryGroupID=") || strings.Contains(filter, "(groupType:") {
			return ldaptest.SearchWithControls(packet, []ldap.Control{ldap.NewControlPaging(256)}, selected...)
		}
		return ldaptest.Search(packet, selected...)
	})
	client, err := ldapclient.NewADClientContext(t.Context(), nil, ldapclient.Config{
		CacheWriter: ldapcache.Writer{State: cacheState},
		Server:      server.URL, Dialer: server, Trust: server.Trust, Isolated: true, ProxySearch: true, BaseDN: nativeMemberBase,
		DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	d, err := New(nil, Config{
		DNSDomain: "example.test", KerberosKeytab: path,
		KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", LDAPProxyReads: true, ExternalInfrastructure: true,
		CacheWriter: ldapcache.Writer{State: cacheState},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := d.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	d.dcClients[client.ServerHost()] = client
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"},
		Checkpoint: d.QueryCheckpoint, Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := d.WithContext(ctx)
			return nativeMembershipDomainBackend{view}, view.QueryFence()
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Retire()
	read := func(ctx context.Context) error {
		membership, membershipErr := service.NativeGroups(ctx, "alice")
		if membershipErr != nil {
			return membershipErr
		}
		if membership.Primary != 21001 || !slices.Equal(membership.Supplementary, []uint32{21002}) {
			t.Fatalf("native POSIX token projection: %+v", membership)
		}
		for _, lookup := range []func() (*ldapattr.GroupInfo, error){
			func() (*ldapattr.GroupInfo, error) { return service.NativeGroupByName(ctx, "alias") },
			func() (*ldapattr.GroupInfo, error) { return service.NativeGroupByGID(ctx, 21002) },
		} {
			group, lookupErr := lookup()
			if lookupErr != nil {
				return lookupErr
			}
			if !slices.Equal(group.Members, []string{"alice", "bob"}) {
				t.Fatalf("nested/primary-only group projection: %+v", group)
			}
		}
		aliases, aliasErr := service.NativeAliasSIDs(ctx, domainSID, []string{domainSID + "-2002"})
		if aliasErr != nil {
			return aliasErr
		}
		if !slices.Equal(aliases, []string{domainSID + "-2001"}) {
			t.Fatalf("direct group alias proof: %v", aliases)
		}
		aliases, aliasErr = service.NativeAliasSIDs(ctx, domainSID, []string{domainSID + "-1000"})
		if aliasErr != nil {
			return aliasErr
		}
		if len(aliases) != 0 {
			t.Fatalf("user-token aliases replaced direct SID-set membership: %v", aliases)
		}
		kind, aliasErr := service.NativeSIDNameType(ctx, domainSID+"-2001")
		if aliasErr == nil && kind != 4 {
			t.Fatalf("native alias metadata lost: %d", kind)
		}
		return aliasErr
	}
	for i := 0; i < 3; i++ {
		check, checkpointErr := d.QueryCheckpoint(t.Context())
		if checkpointErr != nil {
			t.Fatal(checkpointErr)
		}
		revision, policy, before := d.identityStore().Revision(), cacheState.QueryRevision(), reads.Load()
		attempts := 0
		if atomicErr := service.Atomic(t.Context(), func(ctx context.Context) error { attempts++; return read(ctx) }); atomicErr != nil {
			t.Fatalf("real membership census self-invalidated: %v", atomicErr)
		}
		if attempts != 1 || reads.Load() <= before || revision != d.identityStore().Revision() || policy != cacheState.QueryRevision() {
			t.Fatalf("bounded census wrote cache or retried: attempts=%d reads=%d revision=%d/%d policy=%d/%d",
				attempts, reads.Load()-before, revision, d.identityStore().Revision(), policy, cacheState.QueryRevision())
		}
		if checkpointErr := check(t.Context()); checkpointErr != nil {
			t.Fatalf("membership reads invalidated lifetime checkpoint: %v", checkpointErr)
		}
	}
	check, err := d.QueryCheckpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, searchErr := client.Search(ldap.NewSearchRequest(alias.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 0, false, "(objectClass=*)", []string{"*"}, nil)); searchErr != nil {
		t.Fatal(searchErr)
	}
	if checkpointErr := check(t.Context()); !errors.Is(checkpointErr, ldapattr.ErrIdentityChanged) {
		t.Fatalf("ordinary persistent search stopped invalidating source checkpoint: %v", checkpointErr)
	}
	if deleteErr := (ldapcache.Writer{State: ldapcache.NewState(nil, stores)}).DeleteRecord(alice.DN); deleteErr != nil {
		t.Fatal(deleteErr)
	}
	attempts := 0
	if atomicErr := service.Atomic(t.Context(), func(ctx context.Context) error { attempts++; return read(ctx) }); atomicErr != nil || attempts != 2 {
		t.Fatalf("cold point read did not warm once and stabilize: attempts=%d err=%v", attempts, atomicErr)
	}
	invalidate.Store(true)
	attempts = 0
	err = service.Atomic(t.Context(), func(ctx context.Context) error { attempts++; return read(ctx) })
	if identityquery.CodeOf(err) != identityquery.Busy || attempts != 2 {
		t.Fatalf("real cache changes escaped the composed source fence: attempts=%d err=%v", attempts, err)
	}
	if server.UserBinds.Load() != 0 || server.PlainOperations.Load() != 0 || len(d.ldapBorrowers) != 0 || len(d.ldapRetired) != 0 {
		t.Fatal("membership proof leaked leases or weakened machine/TLS protection")
	}
}
