package netgroup

import (
	"errors"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

var ErrSchema = errors.New("configured RFC2307 netgroup schema could not be certified")

// A successful empty search for an unknown LDAP objectClass is not evidence
// of absence. Certify the declared source schema before searching its entries.
func verifySchema(search searcher) error {
	root, err := search.Search(ldap.NewSearchRequest("", ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 0, false, "(objectClass=*)", []string{"schemaNamingContext"}, nil))
	if err != nil {
		return sourceError(err)
	}
	if root == nil || len(root.Entries) != 1 || root.Entries[0] == nil ||
		root.Entries[0].DN != "" || len(root.Referrals) != 0 {
		return ErrSchema
	}
	context, err := ldapattr.SingleAttribute(root.Entries[0], "schemaNamingContext")
	if err != nil || len(context) > 4096 || strings.ContainsAny(context, "\x00\r\n") {
		return ErrSchema
	}
	dn, err := ldap.ParseDN(context)
	if err != nil || len(dn.RDNs) == 0 {
		return ErrSchema
	}
	result, err := search.Search(ldap.NewSearchRequest(context, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases,
		3, 0, false, "(|(&(objectClass=classSchema)(lDAPDisplayName=nisNetgroup))"+
			"(&(objectClass=attributeSchema)(|(lDAPDisplayName=nisNetgroupTriple)(lDAPDisplayName=memberNisNetgroup))))",
		[]string{"objectClass", "lDAPDisplayName", "governsID", "attributeID"}, nil))
	if err != nil {
		return sourceError(err)
	}
	if result == nil || len(result.Entries) != 3 || len(result.Referrals) != 0 {
		return ErrSchema
	}
	expected := map[string]string{"nisnetgroup": "1.3.6.1.1.1.2.8", "nisnetgrouptriple": "1.3.6.1.1.1.1.14", "membernisnetgroup": "1.3.6.1.1.1.1.13"}
	seen := map[string]bool{}
	for _, entry := range result.Entries {
		if entry == nil {
			return ErrSchema
		}
		actual, err := ldap.ParseDN(entry.DN)
		if err != nil || !dn.AncestorOfFold(actual) {
			return ErrSchema
		}
		name, err := ldapattr.SingleAttribute(entry, "lDAPDisplayName")
		if err != nil {
			return ErrSchema
		}
		key := strings.ToLower(name)
		oid, known := expected[key]
		if !known || seen[key] {
			return ErrSchema
		}
		class, attribute := "attributeSchema", "attributeID"
		if key == "nisnetgroup" {
			class, attribute = "classSchema", "governsID"
		}
		classes := entry.GetEqualFoldAttributeValues("objectClass")
		if !containsClass(classes, class) {
			return ErrSchema
		}
		if actual, err := ldapattr.SingleAttribute(entry, attribute); err != nil || actual != oid {
			return ErrSchema
		}
		seen[key] = true
	}
	return nil
}

func containsClass(classes []string, want string) bool {
	for _, class := range classes {
		if strings.EqualFold(class, want) {
			return true
		}
	}
	return false
}
