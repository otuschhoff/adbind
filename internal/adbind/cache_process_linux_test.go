//go:build linux

package adbind

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/ldap/v3"
)

const linuxCachePolicy = "{cache_enabled: true, negative_ttl: 250ms, allowed_attributes: [cn, objectClass, member, memberOf, sAMAccountName, whenChanged, objectSid], auth: {caller_rate_per_second: 1000, account_rate_per_second: 1000}}"

type linuxCachePeer struct {
	mu      sync.Mutex
	queries map[string]int
	version atomic.Int32
	outage  atomic.Bool
}

func (p *linuxCachePeer) calls(base string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.queries[strings.ToLower(base)]
}

func (p *linuxCachePeer) reply(request *ber.Packet, identity string) []byte {
	if request.Children[1].Tag != ldap.ApplicationSearchRequest {
		return protectedFixtureResponse(request, identity)
	}
	fields := request.Children[1].Children
	base, ok := fields[0].Value.(string)
	if !ok {
		return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
	}
	if !strings.HasPrefix(strings.ToLower(base), "cn=cache") {
		return cachePeerNonCacheReply(request, identity, base, fields)
	}
	p.mu.Lock()
	if p.queries == nil {
		p.queries = make(map[string]int)
	}
	p.queries[strings.ToLower(base)]++
	p.mu.Unlock()
	if p.outage.Load() {
		return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultUnavailable)
	}
	if strings.Contains(base, "Missing") {
		return ldaptest.Search(request)
	}
	if strings.Contains(base, "Denied") {
		return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultInsufficientAccessRights)
	}
	if strings.Contains(base, "Partial") {
		return ldaptest.Search(request, ldap.NewEntry(base, map[string][]string{"unrequested": {"bad"}}))
	}
	values := map[string][]string{
		"cn":             {fmt.Sprintf("%s-v%d", identity, p.version.Load())},
		"objectClass":    {"group"},
		"member":         {"cn=One,dc=example,dc=test", "cn=Two,dc=example,dc=test"},
		"memberOf":       {"cn=Parent,dc=example,dc=test"},
		"sAMAccountName": {"CACHE"},
		"whenChanged":    {"20261012000000.0Z"},
	}
	selected := make(map[string][]string)
	for _, field := range fields[7].Children {
		name, ok := field.Value.(string)
		if !ok {
			return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
		}
		if name == "1.1" {
			continue
		}
		for attribute, value := range values {
			if strings.EqualFold(name, attribute) {
				includeValues, ok := fields[5].Value.(bool)
				if !ok {
					return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
				}
				if includeValues {
					value = nil
				}
				selected[name] = value
			}
		}
	}
	result := ldap.NewEntry(base, selected)
	if len(request.Children) == 3 {
		for _, packet := range request.Children[2].Children {
			control, err := ldap.DecodeControl(packet)
			if err == nil && control.GetControlType() == ldap.ControlTypePaging {
				return ldaptest.SearchWithControls(request, []ldap.Control{ldap.NewControlPaging(1)}, result)
			}
		}
	}
	return ldaptest.Search(request, result)
}

func cachePeerNonCacheReply(request *ber.Packet, identity, base string, fields []*ber.Packet) []byte {
	// Invented metadata would persist and fence unrelated cold reads.
	filter, err := ldap.DecompileFilter(fields[6])
	if err != nil {
		return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
	}
	metadata := strings.EqualFold(base, "dc=example,dc=test") && filter == "(objectClass=*)" ||
		strings.HasPrefix(strings.ToLower(base), "cn=system,") ||
		strings.HasPrefix(strings.ToLower(base), "cn=sites,") ||
		strings.HasPrefix(strings.ToLower(base), "cn=partitions,")
	if base == "" {
		rootMetadata, valid := cachePeerRootMetadata(fields[7].Children)
		if !valid {
			return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultProtocolError)
		}
		metadata = metadata || rootMetadata
	}
	if metadata {
		return ldaptest.Result(request, ldap.ApplicationSearchResultDone, ldap.LDAPResultUnwillingToPerform)
	}
	return protectedFixtureResponse(request, identity)
}

func cachePeerRootMetadata(attributes []*ber.Packet) (bool, bool) {
	var forest, configuration, writableProbe bool
	for _, attribute := range attributes {
		name, ok := attribute.Value.(string)
		if !ok {
			return false, false
		}
		forest = forest || strings.EqualFold(name, "rootDomainNamingContext")
		configuration = configuration || strings.EqualFold(name, "configurationNamingContext")
		writableProbe = writableProbe || strings.EqualFold(name, "dsServiceName")
	}
	return forest || configuration && !writableProbe, true
}

func cacheExecutableQuery(base, filter string, attributes ...string) *ldap.SearchRequest {
	return ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 0, 2, false, filter, attributes, nil)
}

func TestLinuxShippedCacheCorrectness(t *testing.T) {
	t.Parallel()
	binary := buildLinuxDaemon(t)
	peer := &linuxCachePeer{}
	peer.version.Store(1)
	f := startLinuxDirectoryFixture(t, binary, linuxCachePolicy, "{ldap_ttl_seconds: 1}", peer.reply)
	conn := f.dial(t)
	base := "cn=Cache,dc=example,dc=test"
	search := func(query *ldap.SearchRequest) *ldap.SearchResult {
		t.Helper()
		result, err := conn.Search(query)
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	query := cacheExecutableQuery(base, "(objectClass=*)", "cn", "member", "memberOf", "objectClass")
	first := search(query)
	peer.version.Store(2)
	again := search(query)
	if peer.calls(base) != 1 || first.Entries[0].GetAttributeValue("cn") != again.Entries[0].GetAttributeValue("cn") {
		t.Fatal("exact result did not cache", peer.calls(base))
	}
	for _, q := range []*ldap.SearchRequest{
		cacheExecutableQuery(base, "(objectClass=*)", "cn"),
		cacheExecutableQuery(base, "(member=cn=One,dc=example,dc=test)", "cn"),
		cacheExecutableQuery(base, "(memberOf=cn=Parent,dc=example,dc=test)", "cn"),
	} {
		if len(search(q).Entries) != 1 {
			t.Fatal("complete object/direct relationship reuse failed")
		}
	}
	if peer.calls(base) != 1 || f.snapshot(t).LDAP.Cache.ObjectHits < 3 {
		t.Fatal("object/direct relationship reuse searched upstream", peer.calls(base), f.snapshot(t).LDAP)
	}
	search(cacheExecutableQuery(base, "(objectClass=*)", "sAMAccountName"))
	if peer.calls(base) != 2 {
		t.Fatal("unfetched attribute established absence")
	}
	limited := cacheExecutableQuery(base, "(cn=shape)", "cn")
	limited.SizeLimit = 1
	search(limited)
	typed := cacheExecutableQuery(base, "(cn=shape)", "cn")
	typed.TypesOnly = true
	if entries := search(typed).Entries; len(entries) != 1 || len(entries[0].Attributes[0].Values) != 0 {
		t.Fatal("types-only query inherited values")
	}
	if peer.calls(base) != 4 {
		t.Fatal("exact query limits/types were merged", peer.calls(base))
	}
	negative := "cn=CacheMissing,dc=example,dc=test"
	for range 2 {
		if len(search(cacheExecutableQuery(negative, "(objectClass=*)", "cn")).Entries) != 0 {
			t.Fatal("negative query became positive")
		}
	}
	if peer.calls(negative) != 1 {
		t.Fatal("authoritative absence did not cache")
	}
	time.Sleep(300 * time.Millisecond)
	search(cacheExecutableQuery(negative, "(objectClass=*)", "cn"))
	if peer.calls(negative) != 2 {
		t.Fatal("negative TTL was sliding or ignored")
	}
	for _, rejected := range []string{"Denied", "Partial"} {
		dn := "cn=Cache" + rejected + ",dc=example,dc=test"
		for range 2 {
			if _, err := conn.Search(cacheExecutableQuery(dn, "(objectClass=*)", "cn")); err == nil {
				t.Fatal("failed/partial result succeeded", rejected)
			}
		}
		if peer.calls(dn) != 2 {
			t.Fatal("failed/partial result was cached")
		}
	}
	const uncachedDN = "cn=CacheBypass,dc=example,dc=test"
	for range 2 {
		search(cacheExecutableQuery(uncachedDN, "(objectClass=*)", "whenChanged"))
		page := cacheExecutableQuery(uncachedDN, "(objectClass=*)", "cn")
		page.Controls = []ldap.Control{ldap.NewControlPaging(1)}
		search(page)
	}
	if peer.calls(uncachedDN) != 4 {
		t.Fatal("volatile/paged result was replayed", peer.calls(uncachedDN))
	}
	userDN := "cn=CacheUser,dc=example,dc=test"
	query = cacheExecutableQuery(userDN, "(objectClass=*)", "cn")
	machine := search(query).Entries[0].GetAttributeValue("cn")
	firstUser := f.dial(t)
	f.startTLS(t, firstUser)
	if err := firstUser.Bind("alice@example.test", "fixture-valid"); err != nil {
		t.Fatal(err)
	}
	userResult, err := firstUser.Search(query)
	if err != nil || userResult.Entries[0].GetAttributeValue("cn") == machine {
		t.Fatal("machine cache crossed into bound-user authority", err)
	}
	peer.version.Store(3)
	secondUser := f.dial(t)
	f.startTLS(t, secondUser)
	if secondUserBindErr := secondUser.Bind("alice@example.test", "fixture-valid"); secondUserBindErr != nil {
		t.Fatal(secondUserBindErr)
	}
	secondResult, err := secondUser.Search(query)
	if err != nil || secondResult.Entries[0].GetAttributeValue("cn") == userResult.Entries[0].GetAttributeValue("cn") {
		t.Fatal("same identity inherited a different session's snapshot", err)
	}
	originalUser, err := firstUser.Search(query)
	if err != nil || originalUser.Entries[0].GetAttributeValue("cn") != userResult.Entries[0].GetAttributeValue("cn") {
		t.Fatal("independent session cache was overwritten", err)
	}
	if peer.calls(userDN) != 3 {
		t.Fatal("authorization/session namespaces searched or reused incorrectly", peer.calls(userDN))
	}
	expiring := "cn=CacheExpires,dc=example,dc=test"
	search(cacheExecutableQuery(expiring, "(objectClass=*)", "cn"))
	time.Sleep(600 * time.Millisecond)
	search(cacheExecutableQuery(expiring, "(objectClass=*)", "cn"))
	time.Sleep(500 * time.Millisecond)
	peer.outage.Store(true)
	if _, err := conn.Search(cacheExecutableQuery(expiring, "(objectClass=*)", "cn")); err == nil {
		t.Fatal("expired membership/query accepted in outage or hit extended TTL")
	}
	peer.outage.Store(false)
	f.replace(t, "cache_enabled: true", "cache_enabled: false")
	conn = f.dial(t)
	for range 2 {
		search(cacheExecutableQuery(base, "(objectClass=*)", "cn"))
	}
	if cache := f.snapshot(t).LDAP.Cache; cache.Storage.Entries != 0 || cache.Fills != 0 || cache.Shared != 0 {
		t.Fatal("disabled generation cached or coalesced", cache)
	}
	f.process.stop(t, syscall.SIGTERM)
	waitLinux(t, func() bool { return f.upstream.Active.Load() == 0 }, "cache owner channel cleanup")
}
