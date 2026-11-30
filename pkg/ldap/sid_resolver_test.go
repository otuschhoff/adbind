package ldap

import (
	"context"
	"errors"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

func TestLegacyClientSIDLookup(t *testing.T) {
	t.Parallel()

	const (
		sid  = "S-1-5-21-5-7-6-1001"
		name = "a*lice"
	)
	for _, lookup := range []struct {
		name, input, filter, attr, value, missing string
		call                                      func(Client, string) (string, int, error)
	}{
		{
			name: "by SID", input: sid, filter: "(objectSid=" + sid + ")",
			attr: "sAMAccountName", value: name, missing: "SID not found: " + sid, call: Client.LookupSID,
		},
		{
			name: "by name", input: name, filter: `(sAMAccountName=a\2alice)`,
			attr: "objectSid", value: sid, missing: "name not found: " + name, call: Client.LookupName,
		},
	} {
		t.Run(lookup.name, func(t *testing.T) {
			for _, tc := range []lookupReply{
				{name: "user", class: "user", kind: 1},
				{name: "group", class: "group", kind: 2},
				{name: "unknown class", class: "computer"},
				{name: "empty result"},
				{name: "denial after entry", class: "user", denied: true},
				{name: "timeout after entry", class: "user", timeout: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						const base = "dc=example,dc=test"
						conn, peer := searchTestConnection(t)
						client := NewClient(nil, &mockConnProvider{conn: conn, baseDN: base})
						result := make(chan lookupResult, 1)
						start := time.Now()
						go func() {
							value, kind, err := lookup.call(client, lookup.input)
							result <- lookupResult{value: value, kind: kind, err: err}
						}()
						id := expectUnpagedSearch(t, peer, &ldap.SearchRequest{
							BaseDN: base, Filter: lookup.filter, Attributes: []string{lookup.attr, "objectClass"},
						})
						writeLookupReply(t, peer, id, tc, &ldap.EntryAttribute{Name: lookup.attr, Values: []string{lookup.value}})
						got := <-result
						if elapsed := time.Since(start); tc.timeout && elapsed != 30*time.Second {
							t.Errorf("lookup expired after %v, want 30s", elapsed)
						}
						tc.check(t, got, lookup.value, lookup.missing)
						assertNoMoreSearchTraffic(t, peer)
					})
				})
			}
		})
	}
}

type lookupResult struct {
	value string
	kind  int
	err   error
}

type lookupReply struct {
	name, class     string
	kind            int
	denied, timeout bool
}

func (r lookupReply) check(t *testing.T, got lookupResult, value, missing string) {
	t.Helper()
	switch {
	case r.denied:
		status, ok := errors.AsType[*ldap.Error](got.err)
		if !ok || status.ResultCode != ldap.LDAPResultInsufficientAccessRights {
			t.Errorf("lost LDAP denial: %v", got.err)
		} else if !strings.HasPrefix(got.err.Error(), "search failed: search failed: ") {
			t.Errorf("changed denial context: %v", got.err)
		}
	case r.timeout:
		if !errors.Is(got.err, context.DeadlineExceeded) {
			t.Errorf("lost timeout cause: %v", got.err)
		}
	case r.class == "":
		if got.err == nil || got.err.Error() != missing {
			t.Errorf("lookup error = %v, want %q", got.err, missing)
		}
	default:
		if got.err != nil || got.value != value || got.kind != r.kind {
			t.Errorf("lookup = %+v, want (%q, %d, nil)", got, value, r.kind)
		}
		return
	}
	if got.value != "" || got.kind != 0 {
		t.Errorf("failed lookup published (%q, %d)", got.value, got.kind)
	}
}

func expectUnpagedSearch(t *testing.T, peer net.Conn, want *ldap.SearchRequest) int64 {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	packet, err := ber.ReadPacket(peer)
	if err != nil {
		t.Fatal(err)
	}
	if len(packet.Children) != 2 || packet.Children[1].Tag != ldap.ApplicationSearchRequest {
		t.Fatal("expected one LDAP search request without controls")
	}
	id, ok := packet.Children[0].Value.(int64)
	fields := packet.Children[1].Children
	if !ok || len(fields) != 8 {
		t.Fatal("invalid search message ID or request shape")
	}
	filter, err := ldap.DecompileFilter(fields[6])
	if err != nil {
		t.Fatal(err)
	}
	if fields[0].Value != want.BaseDN || fields[1].Value != int64(ldap.ScopeWholeSubtree) || filter != want.Filter {
		t.Fatalf("unexpected base, scope or filter: %v, %v, %q", fields[0].Value, fields[1].Value, filter)
	}
	attrs := make([]string, 0, len(fields[7].Children))
	for _, attr := range fields[7].Children {
		attrs = append(attrs, attr.Data.String())
	}
	if !slices.Equal(attrs, want.Attributes) {
		t.Fatalf("attributes = %q, want %q", attrs, want.Attributes)
	}
	return id
}

func writeLookupReply(t *testing.T, peer net.Conn, id int64, reply lookupReply, attr *ldap.EntryAttribute) {
	t.Helper()
	if err := peer.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if reply.class != "" {
		writeSearchTestPacket(t, peer, id, searchResultEntry("account", reply.class, attr))
	}
	if reply.kind == 1 {
		writeSearchTestPacket(t, peer, id, searchResultEntry("other", "group", &ldap.EntryAttribute{
			Name: attr.Name, Values: []string{"other"},
		}))
	}
	if reply.timeout {
		return
	}
	code := uint16(ldap.LDAPResultSuccess)
	if reply.denied {
		code = ldap.LDAPResultInsufficientAccessRights
	}
	writeSearchTestDone(t, peer, id, code)
}

func searchResultEntry(cn, class string, attributes ...*ldap.EntryAttribute) *ber.Packet {
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "")
	entry.AppendChild(searchTestString("cn=" + cn + ",dc=example,dc=test"))
	attrs := ber.NewSequence("")
	for _, attribute := range append(attributes, &ldap.EntryAttribute{Name: "objectClass", Values: []string{"top", class}}) {
		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "")
		for _, value := range attribute.Values {
			values.AppendChild(searchTestString(value))
		}
		item := ber.NewSequence("")
		item.AppendChild(searchTestString(attribute.Name))
		item.AppendChild(values)
		attrs.AppendChild(item)
	}
	entry.AppendChild(attrs)
	return entry
}

func searchTestString(value string) *ber.Packet {
	return ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "")
}

func assertNoMoreSearchTraffic(t *testing.T, peer net.Conn) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := peer.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected additional search traffic or connection closure: %v", err)
	}
}
