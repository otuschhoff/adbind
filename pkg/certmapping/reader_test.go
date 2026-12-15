package certmapping

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/directoryquery"
	"github.com/otuschhoff/ldap/v3"
)

const sourceBase = "OU=CertificateUsers,DC=example,DC=test"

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
	profile := certificateProfile()
	entries := []*ldap.Entry{ldap.NewEntry("CN=User,"+base, map[string][]string{"objectClass": {"classSchema"}, "lDAPDisplayName": {profile.Class}, "governsID": {profile.ClassOID}})}
	for name, oid := range profile.Attributes {
		fields := map[string][]string{"objectClass": {"attributeSchema"}, "lDAPDisplayName": {name}, "attributeID": {oid}}
		if kind, ok := profile.Types[name]; ok {
			fields["attributeSyntax"] = []string{kind.Syntax}
			fields["oMSyntax"] = []string{kind.OMSyntax}
			fields["isSingleValued"] = []string{strings.ToUpper(fmt.Sprint(kind.Single))}
			if len(kind.ObjectClass) != 0 {
				fields["oMObjectClass"] = []string{string(kind.ObjectClass)}
			}
		}
		entries = append(entries, ldap.NewEntry("CN="+name+","+base, fields))
	}
	return entries
}

func sourceEntry(der []byte, index int, binary bool) *ldap.Entry {
	field := "userCertificate"
	if binary {
		field += ";binary"
	}
	return ldap.NewEntry(fmt.Sprintf("CN=user-%d,%s", index, sourceBase), map[string][]string{
		"objectClass": {"top", "person", "organizationalPerson", "user"}, "objectGUID": {fmt.Sprintf("%016d", index+1)}, "uSNChanged": {"1"},
		"cn": {fmt.Sprintf("user-%d", index)}, "sAMAccountName": {fmt.Sprintf("user-%d", index)}, field: {string(der)},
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
		if s.mode == "wrong-schema" {
			entries[0].GetAttributeValues("governsID")[0] = "0.0"
		}
		for _, entry := range entries {
			if entry.GetAttributeValue("lDAPDisplayName") != "userCertificate" {
				continue
			}
			switch s.mode {
			case "wrong-attribute":
				entry.GetAttributeValues("attributeID")[0] = "0.0"
			case "wrong-storage":
				entry.GetAttributeValues("oMSyntax")[0] = "127"
			case "wrong-syntax":
				entry.GetAttributeValues("attributeSyntax")[0] = "2.5.5.17"
			case "single-valued":
				entry.GetAttributeValues("isSingleValued")[0] = "TRUE"
			case "duplicate-storage":
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: "oMSyntax", Values: []string{"4"}})
			}
		}
		return &ldap.SearchResult{Entries: entries}, nil
	}
	if request.BaseDN != sourceBase {
		return nil, errors.New("certificate source escaped base")
	}
	if request.Scope == ldap.ScopeBaseObject {
		if s.mode == "missing-base" {
			return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("missing"))
		}
		return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry(sourceBase, map[string][]string{"objectClass": {"organizationalUnit"}})}}, nil
	}
	if request.Filter != "(userCertificate=*)" {
		return nil, errors.New("wrong certificate census filter")
	}
	binary := false
	for _, name := range request.Attributes {
		if name == "userCertificate;binary" {
			binary = true
		} else if name != "objectClass" && name != "objectGUID" && name != "uSNChanged" && name != "cn" && name != "sAMAccountName" {
			return nil, errors.New("private or arbitrary field requested")
		}
	}
	if !binary {
		return nil, errors.New("certificate transfer option omitted")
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

func TestCertificateProtectedCompleteBinarySource(t *testing.T) {
	der := testcert.DER(t, 0)
	for _, binary := range []bool{false, true} {
		session := &sourceSession{entries: []*ldap.Entry{sourceEntry(der, 0, binary)}}
		records, err := Read(t.Context(), nil, session, sourceBase)
		if err != nil || len(records) != 1 || len(records[0].Certificates) != 1 || session.scans != 2 {
			t.Fatal(records, err, session.scans)
		}
	}
	empty := &sourceSession{}
	if records, err := Read(t.Context(), nil, empty, sourceBase); err != nil || len(records) != 0 || empty.scans != 2 {
		t.Fatal("unproven absence", records, err)
	}
}

func TestCertificateSourceFailuresNeverReturnPartialMappings(t *testing.T) {
	der := testcert.DER(t, 0)
	for _, mode := range []string{
		"user-session", "denied", "wrong-schema", "wrong-attribute", "wrong-storage", "wrong-syntax", "single-valued", "duplicate-storage",
		"missing-base", "retired", "unstable", "no-paging", "referral",
		"foreign", "computer", "inherited-computer", "group", "private", "ranged", "double-transfer", "unexpected-option", "invalid-unselected", "duplicate-dn", "bad-guid", "bad-usn",
	} {
		t.Run(mode, func(t *testing.T) {
			entry := sourceEntry(der, 0, true)
			session := &sourceSession{entries: []*ldap.Entry{entry}, mode: mode}
			switch mode {
			case "foreign":
				entry.DN = "CN=user,DC=child,DC=example,DC=test"
			case "computer", "group":
				entry.GetAttributeValues("objectClass")[3] = mode
			case "inherited-computer":
				for _, attribute := range entry.Attributes {
					if attribute.Name == "objectClass" {
						attribute.Values = append(attribute.Values, "computer")
					}
				}
			case "private", "ranged", "double-transfer", "unexpected-option":
				field := map[string]string{"private": "unicodePwd", "ranged": "userCertificate;binary;range=0-1", "double-transfer": "userCertificate", "unexpected-option": "sAMAccountName;binary"}[mode]
				entry.Attributes = append(entry.Attributes, &ldap.EntryAttribute{Name: field, Values: []string{string(der)}})
			case "invalid-unselected":
				session.entries = append(session.entries, sourceEntry([]byte("not DER"), 1, false))
			case "duplicate-dn":
				session.entries = append(session.entries, entry)
			case "bad-guid":
				for _, attr := range entry.Attributes {
					if attr.Name == "objectGUID" {
						attr.ByteValues = [][]byte{[]byte("bad")}
					}
				}
			case "bad-usn":
				entry.GetAttributeValues("uSNChanged")[0] = "0"
			}
			if records, err := Read(t.Context(), nil, session, sourceBase); records != nil || err == nil {
				t.Fatal("invalid source became success or absence", records, err)
			}
			if session.scans > directoryquery.MaxScans {
				t.Fatal("unbounded source retries")
			}
		})
	}
}
