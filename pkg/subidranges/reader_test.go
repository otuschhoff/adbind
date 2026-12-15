package subidranges

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/ldap/v3"
)

const sourceBase = "OU=SubIDs,DC=example,DC=test"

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

func schemaEntries(base string) []*ldap.Entry {
	profile := subIDProfile()
	entries := []*ldap.Entry{ldap.NewEntry("CN=ipaSubordinateId,"+base, map[string][]string{
		"objectClass": {"classSchema"}, "lDAPDisplayName": {profile.Class}, "governsID": {profile.ClassOID},
	})}
	for name, oid := range profile.Attributes {
		kind := profile.Types[name]
		fields := map[string][]string{
			"objectClass": {"attributeSchema"}, "lDAPDisplayName": {name}, "attributeID": {oid},
			"attributeSyntax": {kind.Syntax}, "oMSyntax": {kind.OMSyntax}, "isSingleValued": {"TRUE"},
		}
		if len(kind.ObjectClass) != 0 {
			fields["oMObjectClass"] = []string{string(kind.ObjectClass)}
		}
		entries = append(entries, ldap.NewEntry("CN="+name+","+base, fields))
	}
	return entries
}

func sourceEntry(index int) *ldap.Entry {
	offset := int64(index)
	return ldap.NewEntry(fmt.Sprintf("CN=range-%d,%s", index, sourceBase), map[string][]string{
		"objectClass": {"top", "container", "ipaSubordinateId"}, "objectGUID": {fmt.Sprintf("%016d", index+1)}, "uSNChanged": {"1"},
		"cn": {fmt.Sprintf("range-%d", index)}, "ipaOwner": {fmt.Sprintf("CN=user-%d,DC=example,DC=test", index)},
		"ipaSubUidNumber": {fmt.Sprint(2147483648 + offset*65536)}, "ipaSubUidCount": {"65536"},
		"ipaSubGidNumber": {fmt.Sprint(3000000000 + offset*32768)}, "ipaSubGidCount": {"32768"},
	})
}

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
		entries := schemaEntries(request.BaseDN)
		switch s.mode {
		case "missing-schema":
			entries = entries[:1]
		case "wrong-schema":
			entries[0].GetAttributeValues("governsID")[0] = "0.0"
		case "int32-schema", "multivalue-schema", "wrong-om", "case-schema", "wrong-dn-class":
			for _, entry := range entries[1:] {
				name := entry.GetAttributeValue("lDAPDisplayName")
				switch {
				case s.mode == "case-schema":
					entry.GetAttributeValues("lDAPDisplayName")[0] = strings.ToUpper(name)
					entry.GetAttributeValues("attributeSyntax")[0] = "0.0"
				case s.mode == "int32-schema" && name != "ipaOwner":
					entry.GetAttributeValues("attributeSyntax")[0] = "2.5.5.9"
				case s.mode == "multivalue-schema":
					entry.GetAttributeValues("isSingleValued")[0] = "FALSE"
				case s.mode == "wrong-om":
					entry.GetAttributeValues("oMSyntax")[0] = "2"
				case s.mode == "wrong-dn-class" && name == "ipaOwner":
					for _, attr := range entry.Attributes {
						if attr.Name == "oMObjectClass" {
							attr.ByteValues = [][]byte{[]byte("bad")}
						}
					}
				}
			}
		}
		return &ldap.SearchResult{Entries: entries}, nil
	}
	if request.BaseDN != sourceBase {
		return nil, errors.New("source escaped configured base")
	}
	if request.Scope == ldap.ScopeBaseObject {
		if s.mode == "missing-base" {
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing"))
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(sourceBase, map[string][]string{"objectClass": {"organizationalUnit"}})}}, nil
	}
	if request.Filter != "(objectClass=ipaSubordinateId)" {
		return nil, errors.New("wrong allocation census filter")
	}
	profile := subIDProfile()
	for _, name := range request.Attributes {
		if name != "objectClass" && name != "objectGUID" && name != "uSNChanged" && name != "cn" && profile.Attributes[name] == "" {
			return nil, errors.New("arbitrary/private attribute requested")
		}
	}
	s.scans++
	if s.mode == "retired" {
		s.retired = true
	}
	if s.mode == "unstable" {
		s.entries[0].GetAttributeValues("uSNChanged")[0] = fmt.Sprint(s.scans)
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

func TestCompleteProtectedSourceAndEmptyCoverage(t *testing.T) {
	session := &sourceSession{entries: []*ldap.Entry{sourceEntry(0)}}
	records, err := Read(t.Context(), nil, session, sourceBase)
	if err != nil || len(records) != 1 || records[0].UID.Start != 2147483648 || records[0].GID.Count != 32768 || session.scans != 2 {
		t.Fatal(records, err, session.scans)
	}
	session.entries[0].GetAttributeValues("ipaOwner")[0] = "changed"
	if records[0].OwnerDN != "cn=user-0,dc=example,dc=test" {
		t.Fatal("projection not detached", records)
	}
	empty := &sourceSession{}
	if records, err := Read(t.Context(), nil, empty, sourceBase); err != nil || len(records) != 0 || empty.scans != 2 {
		t.Fatal("absence without coverage", records, err)
	}
}

func TestSourceFailuresNeverReturnPartialAllocations(t *testing.T) {
	for _, mode := range []string{
		"user-session", "denied", "wrong-schema", "missing-schema", "int32-schema", "multivalue-schema", "wrong-om", "case-schema", "wrong-dn-class",
		"missing-base", "retired", "unstable", "no-paging", "referral", "foreign-entry", "foreign-owner", "group-class", "bad-guid", "bad-usn",
		"private", "ranged", "duplicate-entry", "equivalent-entry", "duplicate-owner", "overlap-unselected", "missing-gid", "multivalue", "zero", "negative", "overflow", "noncanonical", "invalid-owner",
	} {
		t.Run(mode, func(t *testing.T) {
			entry := sourceEntry(0)
			session := &sourceSession{mode: mode, entries: []*ldap.Entry{entry}}
			switch mode {
			case "foreign-entry":
				entry.DN = "CN=range,DC=child,DC=example,DC=test"
			case "foreign-owner":
				entry.GetAttributeValues("ipaOwner")[0] = "CN=user,DC=child,DC=example,DC=test"
			case "group-class":
				entry.GetAttributeValues("objectClass")[2] = "group"
			case "bad-guid":
				for _, attr := range entry.Attributes {
					if attr.Name == "objectGUID" {
						attr.ByteValues = [][]byte{[]byte("bad")}
					}
				}
			case "bad-usn":
				entry.GetAttributeValues("uSNChanged")[0] = "0"
			case "private", "ranged", "multivalue":
				field := map[string]string{"private": "unicodePwd", "ranged": "ipaSubUidNumber;range=0-1", "multivalue": "IPAOWNER"}[mode]
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: field, Values: []string{"bad"}})
			case "duplicate-entry":
				session.entries = append(session.entries, entry)
			case "equivalent-entry":
				entry.DN = "CN=range+UID=7," + sourceBase
				other := sourceEntry(1)
				other.DN = "uid=7+cn=RANGE," + sourceBase
				session.entries = append(session.entries, other)
			case "duplicate-owner", "overlap-unselected":
				other := sourceEntry(1)
				field := "ipaOwner"
				if mode == "overlap-unselected" {
					field = "ipaSubUidNumber"
				}
				other.GetAttributeValues(field)[0] = entry.GetAttributeValue(field)
				session.entries = append(session.entries, other)
			case "missing-gid":
				entry.GetAttributeValues("ipaSubGidCount")[0] = ""
			case "zero", "negative", "overflow", "noncanonical":
				entry.GetAttributeValues("ipaSubUidNumber")[0] = map[string]string{"zero": "0", "negative": "-1", "overflow": "4294967296", "noncanonical": "01"}[mode]
			case "invalid-owner":
				entry.GetAttributeValues("ipaOwner")[0] = "alice"
			}
			if records, err := Read(t.Context(), nil, session, sourceBase); records != nil || err == nil {
				t.Fatal("invalid source became absence/success", records, err)
			}
			if session.scans > directoryquery.MaxScans {
				t.Fatal("unbounded source retries")
			}
		})
	}
}
