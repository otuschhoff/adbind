package sshkeys

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/ldap/v3"
)

const sourceBase = "OU=SSH,DC=example,DC=test"

type sourceSession struct {
	host            bool
	mode            string
	entries         []*ldap.Entry
	scans, searches int
	retired         bool
}

func (s *sourceSession) DC() string       { return "dc.example.test" }
func (s *sourceSession) Identity() string { return "MACHINE$@EXAMPLE.TEST" }
func (s *sourceSession) schemaResult(request *ldap.SearchRequest) *ldap.SearchResult {
	p := userProfile()
	if s.host {
		p = hostProfile()
	}
	if strings.Contains(request.Filter, "lDAPDisplayName=ldapPublicKey") {
		p = auxiliaryProfile()
	}
	entries := []*ldap.Entry{ldap.NewEntry("CN="+p.Class+","+request.BaseDN, map[string][]string{
		"objectClass": {"classSchema"}, "lDAPDisplayName": {p.Class}, "governsID": {p.ClassOID},
	})}
	for name, oid := range p.Attributes {
		if s.mode == "wrong-schema" {
			oid = "0.0"
		}
		entries = append(entries, ldap.NewEntry("CN="+name+","+request.BaseDN, map[string][]string{
			"objectClass": {"attributeSchema"}, "lDAPDisplayName": {name}, "attributeID": {oid},
		}))
	}
	if s.mode == "missing-schema" {
		entries = entries[:1]
	}
	return &ldap.SearchResult{Entries: entries}
}

func (s *sourceSession) IsMachine() bool { return s.mode != "user-session" }
func (s *sourceSession) Current() bool   { return !s.retired }
func (s *sourceSession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, maxBytes int) (*ldap.SearchResult, error) {
	s.searches++
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maxBytes != directoryquery.MaxBytes {
		return nil, errors.New("unbounded source")
	}
	if s.mode == "denied" {
		return nil, ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied"))
	}
	if request.BaseDN == "" {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=example,DC=test"}})}}, nil
	}
	if strings.HasPrefix(request.BaseDN, "CN=Schema,") {
		return s.schemaResult(request), nil
	}
	if request.Scope == ldap.ScopeBaseObject {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(sourceBase, map[string][]string{"objectClass": {"organizationalUnit"}})}}, nil
	}
	for _, attr := range request.Attributes {
		if !strings.EqualFold(attr, "objectClass") && !strings.EqualFold(attr, "objectGUID") && !strings.EqualFold(attr, "uSNChanged") &&
			!strings.EqualFold(attr, "cn") && !strings.EqualFold(attr, "sAMAccountName") && !strings.EqualFold(attr, "dNSHostName") &&
			!strings.EqualFold(attr, "sshPublicKey") && !strings.EqualFold(attr, "msSFU30Aliases") {
			return nil, fmt.Errorf("nonpublic attribute requested: %s", attr)
		}
	}
	s.scans++
	if s.mode == "unstable" && len(s.entries) > 0 {
		s.entries[0].GetEqualFoldAttributeValues("uSNChanged")[0] = fmt.Sprint(s.scans)
	}
	if s.mode == "retired" {
		s.retired = true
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

func sourceEntry(name string, host bool, keys ...string) *ldap.Entry {
	class, attr := "user", "sAMAccountName"
	if host {
		class, attr = "computer", "dNSHostName"
	}
	return ldap.NewEntry("CN="+name+","+sourceBase, map[string][]string{
		"objectClass": {class}, "cn": {name}, attr: {name}, "objectGUID": {"0123456789abcdef"}, "uSNChanged": {"1"}, "sshPublicKey": keys,
	})
}

func TestSSHProtectedSourcesPublicOnlyKeylessAndComputerIsolation(t *testing.T) {
	_, text := testKey(t, 1)
	for _, host := range []bool{false, true} {
		name := "alice"
		read := ReadUsers
		if host {
			name, read = "host.example.test", ReadHosts
		}
		entry := sourceEntry(name, host, text)
		if host {
			entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "msSFU30Aliases", Values: []string{"alias.example.test"}})
		}
		session := &sourceSession{host: host, entries: []*ldap.Entry{entry}}
		records, err := read(t.Context(), nil, session, sourceBase)
		if err != nil || len(records) != 1 || len(records[0].Keys) != 1 || session.scans != 2 {
			t.Fatal(records, err, session.scans)
		}
		entry.GetEqualFoldAttributeValues("sshPublicKey")[0] = "changed"
		if records[0].Name != name {
			t.Fatal("source projection not detached")
		}
		session = &sourceSession{host: host, entries: []*ldap.Entry{sourceEntry(name, host)}}
		records, err = read(t.Context(), nil, session, sourceBase)
		if err != nil || len(records) != 1 || len(records[0].Keys) != 0 {
			t.Fatal("keyless object lost", records, err)
		}
		records, err = read(t.Context(), nil, &sourceSession{host: host}, sourceBase)
		if err != nil || len(records) != 0 {
			t.Fatal("complete empty source", records, err)
		}
	}
	computer := sourceEntry("host", false, "-----BEGIN PRIVATE KEY-----")
	for _, attribute := range computer.Attributes {
		if attribute.Name == "objectClass" {
			attribute.Values = []string{"top", "user", "computer"}
		}
	}
	records, err := ReadUsers(t.Context(), nil, &sourceSession{entries: []*ldap.Entry{computer}}, sourceBase)
	if err != nil || len(records) != 0 {
		t.Fatal("computer key leaked through user inheritance", records, err)
	}
}

func TestSSHSourceFailuresNeverCertifyAbsence(t *testing.T) {
	_, text := testKey(t, 1)
	for _, mode := range []string{
		"user-session", "denied", "missing-schema", "wrong-schema", "unstable", "retired", "no-paging", "referral",
		"private", "options", "multivalued-invalid", "duplicate-decoded", "ranged", "duplicate", "foreign", "wrong-class", "missing-name", "wildcard-host", "bad-usn", "bad-guid", "private-field",
	} {
		t.Run(mode, func(t *testing.T) {
			entry := sourceEntry("alice", false, text)
			session := &sourceSession{mode: mode, entries: []*ldap.Entry{entry}}
			read := ReadUsers
			switch mode {
			case "private":
				entry.GetEqualFoldAttributeValues("sshPublicKey")[0] = "-----BEGIN PRIVATE KEY-----"
			case "options":
				entry.GetEqualFoldAttributeValues("sshPublicKey")[0] = "restrict " + text
			case "multivalued-invalid":
				for _, attr := range entry.Attributes {
					if attr.Name == "sshPublicKey" {
						attr.Values = []string{text, "invalid"}
					}
				}
			case "duplicate-decoded":
				for _, attr := range entry.Attributes {
					if attr.Name == "sshPublicKey" {
						attr.Values = []string{text, text + " different comment"}
					}
				}
			case "ranged":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "sshPublicKey;range=0-1", Values: []string{text}})
			case "duplicate":
				session.entries = append(session.entries, entry)
			case "foreign":
				entry.DN = "CN=alice,DC=child,DC=example,DC=test"
			case "wrong-class":
				entry.GetEqualFoldAttributeValues("objectClass")[0] = "group"
			case "missing-name":
				entry.GetEqualFoldAttributeValues("sAMAccountName")[0] = ""
			case "wildcard-host":
				session.host = true
				session.entries = []*ldap.Entry{sourceEntry("*.example.test", true, text)}
				read = ReadHosts
			case "bad-usn":
				entry.GetEqualFoldAttributeValues("uSNChanged")[0] = "0"
			case "bad-guid":
				for _, attribute := range entry.Attributes {
					if attribute.Name == "objectGUID" {
						attribute.ByteValues = [][]byte{[]byte("bad")}
					}
				}
			case "private-field":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "unicodePwd", Values: []string{"secret"}})
			}
			if records, err := read(t.Context(), nil, session, sourceBase); records != nil || err == nil {
				t.Fatal("invalid source became keys/absence", records, err)
			}
			if mode == "user-session" && session.searches != 0 {
				t.Fatal("unprotected schema read")
			}
			if session.scans > directoryquery.MaxScans {
				t.Fatal("unbounded source retries")
			}
		})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := ReadUsers(ctx, nil, &sourceSession{}, sourceBase); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	//lint:ignore SA1012 Verify that a nil context cannot authorize source reads.
	if _, err := ReadUsers(nil, nil, &sourceSession{}, sourceBase); err == nil { //nolint:staticcheck // SA1012: intentionally test nil-context refusal.
		t.Fatal("nil context")
	}
	if _, err := ReadUsers(t.Context(), nil, nil, sourceBase); err == nil {
		t.Fatal("nil source")
	}
}
