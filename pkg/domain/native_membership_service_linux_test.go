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
	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/gokrb5/v8/keytab"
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
	switch filter.Tag {
	case ldap.FilterAnd:
		for _, child := range filter.Children {
			if !nativeMembershipFilterMatches(entry, child) {
				return false
			}
		}
		return true
	case ldap.FilterOr:
		for _, child := range filter.Children {
			if nativeMembershipFilterMatches(entry, child) {
				return true
			}
		}
	case ldap.FilterNot:
		return !nativeMembershipFilterMatches(entry, filter.Children[0])
	case ldap.FilterPresent:
		return len(entry.GetEqualFoldAttributeValues(filter.Data.String())) != 0
	case ldap.FilterEqualityMatch:
		for _, value := range entry.GetEqualFoldAttributeValues(filter.Children[0].Value.(string)) {
			if strings.EqualFold(value, filter.Children[1].Value.(string)) {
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
	if err := persist.CloseGlobal(); err != nil {
		t.Fatal(err)
	}
	if _, err := persist.InitializeGlobal(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { persist.CloseGlobal() })
	for _, entry := range entries {
		if err := ldapcache.SaveProjectedEntry("dc.example.test", entry, []string{"*"}); err != nil {
			t.Fatal(err)
		}
	}
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", "synthetic-atomic-membership-only", time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "machine.keytab")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	var reads atomic.Int32
	var invalidate atomic.Bool
	server := ldaptest.StartMachine(t, kt, func(packet *ber.Packet, identity string) []byte {
		if packet.Children[1].Tag != ldap.ApplicationSearchRequest {
			return nil
		}
		if identity != "machine" {
			t.Error("membership operation used a non-machine identity")
		}
		reads.Add(1)
		if invalidate.Load() {
			ldapcache.InvalidateQueries()
		}
		operation := packet.Children[1]
		base := operation.Children[0].Value.(string)
		filter, err := ldap.DecompileFilter(operation.Children[6])
		if err != nil {
			t.Error(err)
		}
		var selected []*ldap.Entry
		for _, entry := range entries {
			if operation.Children[1].Value.(int64) == ldap.ScopeBaseObject && !strings.EqualFold(base, entry.DN) {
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
	client, err := ldapclient.NewADClientContext(t.Context(), ldapclient.Config{
		Server: server.URL, Dialer: server, Trust: server.Trust, Isolated: true, ProxySearch: true, BaseDN: nativeMemberBase,
		DNSDomain: "example.test", KerberosKeytab: path, KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", KerberosKDCOverride: server.KDC,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	d, err := New(Config{
		DNSDomain: "example.test", KerberosKeytab: path,
		KerberosPrincipal: "MACHINE$@EXAMPLE.TEST", LDAPProxyReads: true, ExternalInfrastructure: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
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
		membership, err := service.NativeGroups(ctx, "alice")
		if err != nil {
			return err
		}
		if membership.Primary != 21001 || !slices.Equal(membership.Supplementary, []uint32{21002}) {
			t.Fatalf("native POSIX token projection: %+v", membership)
		}
		for _, lookup := range []func() (*ldapattr.GroupInfo, error){
			func() (*ldapattr.GroupInfo, error) { return service.NativeGroupByName(ctx, "alias") },
			func() (*ldapattr.GroupInfo, error) { return service.NativeGroupByGID(ctx, 21002) },
		} {
			group, err := lookup()
			if err != nil {
				return err
			}
			if !slices.Equal(group.Members, []string{"alice", "bob"}) {
				t.Fatalf("nested/primary-only group projection: %+v", group)
			}
		}
		aliases, err := service.NativeAliasSIDs(ctx, domainSID, []string{domainSID + "-2002"})
		if err != nil {
			return err
		}
		if !slices.Equal(aliases, []string{domainSID + "-2001"}) {
			t.Fatalf("direct group alias proof: %v", aliases)
		}
		aliases, err = service.NativeAliasSIDs(ctx, domainSID, []string{domainSID + "-1000"})
		if err != nil {
			return err
		}
		if len(aliases) != 0 {
			t.Fatalf("user-token aliases replaced direct SID-set membership: %v", aliases)
		}
		kind, err := service.NativeSIDNameType(ctx, domainSID+"-2001")
		if err == nil && kind != 4 {
			t.Fatalf("native alias metadata lost: %d", kind)
		}
		return err
	}
	for i := 0; i < 3; i++ {
		check, err := d.QueryCheckpoint(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		revision, policy, before := d.identityStore().Revision(), ldapcache.QueryRevision(), reads.Load()
		attempts := 0
		if err := service.Atomic(t.Context(), func(ctx context.Context) error { attempts++; return read(ctx) }); err != nil {
			t.Fatalf("real membership census self-invalidated: %v", err)
		}
		if attempts != 1 || reads.Load() <= before || revision != d.identityStore().Revision() || policy != ldapcache.QueryRevision() {
			t.Fatalf("bounded census wrote cache or retried: attempts=%d reads=%d revision=%d/%d policy=%d/%d",
				attempts, reads.Load()-before, revision, d.identityStore().Revision(), policy, ldapcache.QueryRevision())
		}
		if err := check(t.Context()); err != nil {
			t.Fatalf("membership reads invalidated lifetime checkpoint: %v", err)
		}
	}
	check, err := d.QueryCheckpoint(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Search(ldap.NewSearchRequest(alias.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 0, false, "(objectClass=*)", []string{"*"}, nil)); err != nil {
		t.Fatal(err)
	}
	if err := check(t.Context()); !errors.Is(err, ldapattr.ErrIdentityChanged) {
		t.Fatalf("ordinary persistent search stopped invalidating source checkpoint: %v", err)
	}
	if err := ldapcache.DeleteRecord(alice.DN); err != nil {
		t.Fatal(err)
	}
	attempts := 0
	if err := service.Atomic(t.Context(), func(ctx context.Context) error { attempts++; return read(ctx) }); err != nil || attempts != 2 {
		t.Fatalf("cold point read did not warm once and stabilize: attempts=%d err=%v", attempts, err)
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
