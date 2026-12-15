package sudorules

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/ldap/v3"
)

const sourceBase = "OU=Sudo,DC=example,DC=test"

type sourceSession struct {
	entries []*ldap.Entry
	mode    string
	scans   int
	retired bool
}

func (s *sourceSession) DC() string       { return "dc.example.test" }
func (s *sourceSession) Identity() string { return "MACHINE$@EXAMPLE.TEST" }
func (s *sourceSession) IsMachine() bool  { return s.mode != "user-session" }
func (s *sourceSession) Current() bool    { return !s.retired }
func (s *sourceSession) SearchBounded(ctx context.Context, request *ldap.SearchRequest, maximum int) (*ldap.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if maximum != directoryquery.MaxBytes {
		return nil, errors.New("unbounded source")
	}
	if s.mode == "denied" {
		return nil, ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("denied"))
	}
	if request.BaseDN == "" {
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"schemaNamingContext": {"CN=Schema,CN=Configuration,DC=example,DC=test"}})}}, nil
	}
	if strings.HasPrefix(request.BaseDN, "CN=Schema,") {
		profile := sudoProfile()
		entries := []*ldap.Entry{ldap.NewEntry("CN=sudoRole,"+request.BaseDN, map[string][]string{"objectClass": {"classSchema"}, "lDAPDisplayName": {profile.Class}, "governsID": {profile.ClassOID}})}
		for name, oid := range profile.Attributes {
			if s.mode == "wrong-schema" {
				oid = "0.0"
			}
			entries = append(entries, ldap.NewEntry("CN="+name+","+request.BaseDN, map[string][]string{"objectClass": {"attributeSchema"}, "lDAPDisplayName": {name}, "attributeID": {oid}}))
		}
		if s.mode == "missing-schema" {
			entries = entries[:1]
		}
		return &ldap.SearchResult{Entries: entries}, nil
	}
	if request.Scope == ldap.ScopeBaseObject {
		if s.mode == "missing-base" {
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing"))
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(sourceBase, map[string][]string{"objectClass": {"organizationalUnit"}})}}, nil
	}
	seen := map[string]bool{}
	for _, name := range request.Attributes {
		lower := strings.ToLower(name)
		if seen[lower] {
			return nil, fmt.Errorf("duplicate requested attribute %s", name)
		}
		seen[lower] = true
		if lower != "objectclass" && lower != "objectguid" && lower != "usnchanged" && canonicalAttribute(name) == "" {
			return nil, errors.New("private or arbitrary attribute requested")
		}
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

func sourceEntry(name string) *ldap.Entry {
	return ldap.NewEntry("CN="+name+","+sourceBase, map[string][]string{
		"objectClass": {"sudoRole"}, "objectGUID": {"0123456789abcdef"}, "uSNChanged": {"1"},
		"cn": {name}, "sudoUser": {"alice", "%ops", "+netgroup"}, "sudoHost": {"ALL"}, "sudoCommand": {"/bin/id", "!/bin/sh"},
		"sudoOption": {"authenticate", "env_keep+=EXAMPLE"},
	})
}

func TestSudoCompleteProtectedSourceAndEmptyCoverage(t *testing.T) {
	session := &sourceSession{entries: []*ldap.Entry{sourceEntry("a")}}
	records, err := Read(t.Context(), nil, session, sourceBase)
	if err != nil || len(records) != 1 || session.scans != 2 {
		t.Fatal(records, err)
	}
	if commands := records[0].Values("sudoCommand"); len(commands) != 2 || commands[1] != "!/bin/sh" {
		t.Fatal("unexpected sudo commands", commands)
	}
	session.entries[0].GetEqualFoldAttributeValues("sudoUser")[0] = "changed"
	if users := records[0].Values("sudoUser"); len(users) == 0 || users[0] != "alice" {
		t.Fatal("source not detached")
	}
	empty := &sourceSession{}
	if records, err := Read(t.Context(), nil, empty, sourceBase); err != nil || len(records) != 0 || empty.scans != 2 {
		t.Fatal("absence without complete source", records, err)
	}
}

func TestSudoSourceFailuresNeverReturnPartialRules(t *testing.T) {
	for _, mode := range []string{
		"user-session", "denied", "missing-schema", "wrong-schema", "missing-base", "retired", "unstable", "no-paging", "referral",
		"private", "ranged", "duplicate", "foreign", "wrong-class", "bad-guid", "bad-usn", "invalid-unselected", "invalid-order", "invalid-time",
	} {
		t.Run(mode, func(t *testing.T) {
			entry := sourceEntry("a")
			session := &sourceSession{mode: mode, entries: []*ldap.Entry{entry}}
			switch mode {
			case "private":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "unicodePwd", Values: []string{"private"}})
			case "ranged":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "sudoCommand;range=0-1", Values: []string{"ALL"}})
			case "duplicate":
				session.entries = append(session.entries, entry)
			case "foreign":
				entry.DN = "CN=a,DC=child,DC=example,DC=test"
			case "wrong-class":
				entry.GetEqualFoldAttributeValues("objectClass")[0] = "group"
			case "bad-guid":
				for _, attr := range entry.Attributes {
					if attr.Name == "objectGUID" {
						attr.ByteValues = [][]byte{[]byte("bad")}
					}
				}
			case "bad-usn":
				entry.GetEqualFoldAttributeValues("uSNChanged")[0] = "0"
			case "invalid-unselected":
				bad := sourceEntry("b")
				bad.DN = "CN=b," + sourceBase
				for _, attr := range bad.Attributes {
					if attr.Name == "objectGUID" {
						attr.ByteValues = [][]byte{[]byte("1123456789abcdef")}
					}
				}
				bad.GetEqualFoldAttributeValues("sudoUser")[0] = "bad\nuser"
				session.entries = append(session.entries, bad)
			case "invalid-order":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "sudoOrder", Values: []string{"-1"}})
			case "invalid-time":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "sudoNotAfter", Values: []string{"bad"}})
			}
			if records, err := Read(t.Context(), nil, session, sourceBase); records != nil || err == nil {
				t.Fatal("source failure became policy/absence", records, err)
			}
			if session.scans > directoryquery.MaxScans {
				t.Fatal("unbounded source retries")
			}
		})
	}
}
