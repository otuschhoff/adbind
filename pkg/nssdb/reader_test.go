package nssdb

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/ldap/v3"
)

const databaseBase = "OU=Databases,DC=example,DC=test"

type databaseSession struct {
	profile directoryquery.Profile
	entries []*ldap.Entry
	scans   int
	mode    string
	retired bool
}

func (s *databaseSession) DC() string       { return "dc.example.test" }
func (s *databaseSession) Identity() string { return "MACHINE$@EXAMPLE.TEST" }
func (s *databaseSession) IsMachine() bool  { return true }
func (s *databaseSession) Current() bool    { return !s.retired }
func (s *databaseSession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes != MaxBytes {
		return nil, fmt.Errorf("wrong source byte bound %d", maxBytes)
	}
	if s.mode == "outage" {
		return nil, errors.New("source offline")
	}
	if request.BaseDN == "" {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=example,DC=test"}})}}, nil
	}
	if strings.HasPrefix(request.BaseDN, "CN=Schema,") {
		entries := []*ldap.Entry{ldap.NewEntry("CN="+s.profile.Class+","+request.BaseDN, map[string][]string{
			"objectClass": {"classSchema"}, "lDAPDisplayName": {s.profile.Class}, "governsID": {s.profile.ClassOID},
		})}
		for name, oid := range s.profile.Attributes {
			if s.mode == "wrong-schema" {
				oid = "0.0.0"
			}
			entries = append(entries, ldap.NewEntry("CN="+name+","+request.BaseDN, map[string][]string{
				"objectClass": {"attributeSchema"}, "lDAPDisplayName": {name}, "attributeID": {oid},
			}))
		}
		if s.mode == "missing-schema" {
			entries = entries[:1]
		}
		return &ldap.SearchResult{Entries: entries}, nil
	}
	if request.Scope == ldap.ScopeBaseObject {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(databaseBase, map[string][]string{"objectClass": {"organizationalUnit"}})}}, nil
	}
	if s.profile.Class == "ipHost" && request.Filter != "(ipHostNumber=*)" {
		return nil, errors.New("AD hosts were selected by auxiliary objectClass rather than explicit address publication")
	}
	s.scans++
	if s.mode == "retired" {
		s.retired = true
	}
	if s.mode == "unstable" && len(s.entries) > 0 {
		s.entries[0].GetEqualFoldAttributeValues("uSNChanged")[0] = fmt.Sprint(s.scans)
	}
	result := &ldap.SearchResult{Entries: s.entries, Controls: []ldap.Control{ldap.NewControlPaging(directoryquery.PageSize)}}
	if s.mode == "no-paging" {
		result.Controls = nil
	}
	if s.mode == "referral" {
		result.Referrals = []string{"ldap://foreign.test"}
	}
	return result, nil
}

func databaseEntry(class, name string, attributes map[string][]string) *ldap.Entry {
	attributes["cn"] = []string{name}
	attributes["objectClass"] = []string{class}
	attributes["objectGUID"] = []string{"0123456789abcdef"}
	attributes["uSNChanged"] = []string{"1"}
	return ldap.NewEntry("CN="+name+","+databaseBase, attributes)
}

func TestDatabaseProtectedSourcesAndAliases(t *testing.T) {
	service := &databaseSession{profile: serviceProfile(), entries: []*ldap.Entry{databaseEntry("ipService", "svc", map[string][]string{
		"ipServicePort": {"443"}, "ipServiceProtocol": {"udp", "TCP"}, aliasAttribute: {"alias"},
	})}}
	services, err := ReadServices(t.Context(), nil, service, databaseBase)
	if err != nil || len(services) != 2 || services[0].Protocol != "tcp" || services[1].Protocol != "udp" || services[0].Aliases[0] != "alias" || service.scans != 2 {
		t.Fatal(services, err)
	}
	host := &databaseSession{profile: hostProfile(), entries: []*ldap.Entry{databaseEntry("computer", "host", map[string][]string{
		"ipHostNumber": {"2001:db8::1", "192.0.2.1"}, aliasAttribute: {"host-alias"},
	})}}
	hosts, err := ReadHosts(t.Context(), nil, host, databaseBase)
	if err != nil || len(hosts) != 1 || len(hosts[0].Addresses) != 2 || !hosts[0].Addresses[0].Is4() {
		t.Fatal(hosts, err)
	}
	network := &databaseSession{profile: networkProfile(), entries: []*ldap.Entry{databaseEntry("ipNetwork", "net", map[string][]string{
		"ipNetworkNumber": {"192.168"}, aliasAttribute: {"net-alias"},
	})}}
	networks, err := ReadNetworks(t.Context(), nil, network, databaseBase)
	if err != nil || len(networks) != 1 || networks[0].Address.String() != "0.0.192.168" {
		t.Fatal(networks, err)
	}
}

func TestDatabaseSourcesCannotTurnFailuresIntoAbsence(t *testing.T) {
	for _, mode := range []string{"outage", "missing-schema", "wrong-schema", "retired", "unstable", "no-paging", "referral", "ranged", "foreign", "bad-port", "missing-protocol", "bad-protocol", "bad-alias", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			entry := databaseEntry("ipService", "svc", map[string][]string{"ipServicePort": {"443"}, "ipServiceProtocol": {"tcp"}})
			switch mode {
			case "ranged":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "msSFU30Aliases;range=0-9", Values: []string{"partial"}})
			case "foreign":
				entry.DN = "CN=svc,DC=child," + databaseBase
			case "bad-port":
				entry.GetEqualFoldAttributeValues("ipServicePort")[0] = "65536"
			case "missing-protocol":
				entry.GetEqualFoldAttributeValues("ipServiceProtocol")[0] = ""
			case "bad-protocol":
				entry.GetEqualFoldAttributeValues("ipServiceProtocol")[0] = "bad/proto"
			case "bad-alias":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: aliasAttribute, Values: []string{"bad\x00alias"}})
			case "oversize":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: aliasAttribute, Values: []string{strings.Repeat("x", MaxBytes)}})
			}
			session := &databaseSession{profile: serviceProfile(), entries: []*ldap.Entry{entry}, mode: mode}
			if records, err := ReadServices(t.Context(), nil, session, databaseBase); records != nil || err == nil {
				t.Fatal("source failure became data/absence", records, err)
			}
			if session.scans > directoryquery.MaxScans {
				t.Fatal("unbounded census retries")
			}
		})
	}
	for _, profile := range []directoryquery.Profile{serviceProfile(), hostProfile(), networkProfile()} {
		session := &databaseSession{profile: profile}
		switch profile.Class {
		case "ipService":
			records, err := ReadServices(t.Context(), nil, session, databaseBase)
			if err != nil || len(records) != 0 {
				t.Fatal(records, err)
			}
		case "ipHost":
			records, err := ReadHosts(t.Context(), nil, session, databaseBase)
			if err != nil || len(records) != 0 {
				t.Fatal(records, err)
			}
		case "ipNetwork":
			records, err := ReadNetworks(t.Context(), nil, session, databaseBase)
			if err != nil || len(records) != 0 {
				t.Fatal(records, err)
			}
		}
		if session.scans != 2 {
			t.Fatal("empty inventory not certified")
		}
	}
}

func TestDatabaseSourcesRejectInvalidHostAndNetworkData(t *testing.T) {
	for _, text := range []string{"", "bad", "fe80::1%eth0", "192.0.2.1/24"} {
		session := &databaseSession{profile: hostProfile(), entries: []*ldap.Entry{databaseEntry("ipHost", "host", map[string][]string{"ipHostNumber": {text}})}}
		if got, err := ReadHosts(t.Context(), nil, session, databaseBase); got != nil || err == nil {
			t.Fatal(got, err)
		}
	}
	for _, text := range []string{"", "2001:db8::", "192.0.2.0/24", " 127", "1..2"} {
		session := &databaseSession{profile: networkProfile(), entries: []*ldap.Entry{databaseEntry("ipNetwork", "net", map[string][]string{"ipNetworkNumber": {text}})}}
		if got, err := ReadNetworks(t.Context(), nil, session, databaseBase); got != nil || err == nil {
			t.Fatal(got, err)
		}
	}
}

func TestServiceProtocolExpansionIsBoundedBeforeAllocation(t *testing.T) {
	protocols := make([]string, MaxRecords+1)
	for i := range protocols {
		protocols[i] = "tcp"
	}
	session := &databaseSession{profile: serviceProfile(), entries: []*ldap.Entry{databaseEntry("ipService", "svc", map[string][]string{
		"ipServicePort": {"443"}, "ipServiceProtocol": protocols,
	})}}
	if records, err := ReadServices(t.Context(), nil, session, databaseBase); records != nil || !errors.Is(err, ErrTooLarge) {
		t.Fatal(records, err)
	}
}

func TestEntryNamesNilEntryGuard(t *testing.T) {
	if _, _, err := entryNames(nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("entryNames(nil) = %v, want ErrInvalid", err)
	}
}
