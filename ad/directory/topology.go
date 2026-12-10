package directory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

const (
	attrSiteObject        = "siteObject"
	attrLocation          = "location"
	attrNISNetgroupTriple = "nisNetgroupTriple"
	attrMemberNISNetgroup = "memberNisNetgroup"
	sitesRDNPrefix        = "CN=Sites,"
	subnetsRDNPrefix      = "CN=Subnets,CN=Sites,"
)

// OrganizationalUnit is a caller-owned projection of an AD organizationalUnit.
type OrganizationalUnit struct {
	DN          string
	GUID        secdesc.GUID
	Name        string
	Description string
	ManagedBy   string
	GPLink      string
}

// DefaultOUAttributes returns the attribute list projected by [DecodeOrganizationalUnit].
func DefaultOUAttributes() []string {
	return []string{schema.AttrObjectGUID, attrName, attrDescription, attrManagedBy, attrGPLink}
}

// DecodeOrganizationalUnit decodes an [OrganizationalUnit] from entry.
func DecodeOrganizationalUnit(entry *adldap.Entry) (OrganizationalUnit, error) {
	if entry == nil {
		return OrganizationalUnit{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return OrganizationalUnit{}, fmt.Errorf("ou dn: %w", err)
	}
	ou := OrganizationalUnit{DN: entry.DN}
	if err := decodeOptionalGUIDAndSID(entry, &ou.GUID, nil); err != nil {
		return OrganizationalUnit{}, err
	}
	if err := decodeStringFields(entry, []stringFieldSpec{
		{attrName, &ou.Name},
		{attrDescription, &ou.Description},
		{attrManagedBy, &ou.ManagedBy},
		{attrGPLink, &ou.GPLink},
	}); err != nil {
		return OrganizationalUnit{}, err
	}
	return ou, nil
}

// ListOrganizationalUnits returns all organizationalUnit objects under baseDN,
// sorted deterministically by DN.
func ListOrganizationalUnits(ctx context.Context, searcher Searcher, baseDN string) ([]OrganizationalUnit, error) {
	entries, err := searchSubtreeEntries(ctx, searcher, baseDN, ldap.ScopeWholeSubtree, "(objectClass=organizationalUnit)", DefaultOUAttributes())
	if err != nil {
		return nil, err
	}
	out := make([]OrganizationalUnit, 0, len(entries))
	for i := range entries {
		ou, decErr := DecodeOrganizationalUnit(&entries[i])
		if decErr != nil {
			return nil, fmt.Errorf("decode ou %q: %w", entries[i].DN, decErr)
		}
		out = append(out, ou)
	}
	slices.SortFunc(out, func(a, b OrganizationalUnit) int {
		return cmp.Compare(strings.ToLower(a.DN), strings.ToLower(b.DN))
	})
	return out, nil
}

// Contact is a caller-owned projection of an Active Directory contact object.
type Contact struct {
	DN            string
	GUID          secdesc.GUID
	CN            string
	DisplayName   string
	Mail          string
	TargetAddress string
	Department    string
	Title         string
}

// DefaultContactAttributes returns the attribute list projected by [DecodeContact].
func DefaultContactAttributes() []string {
	return []string{
		schema.AttrObjectGUID,
		schema.AttrCN,
		schema.AttrDisplayName,
		attrMail,
		attrTargetAddress,
		attrDepartment,
		attrTitle,
	}
}

// DecodeContact decodes a [Contact] from entry.
func DecodeContact(entry *adldap.Entry) (Contact, error) {
	if entry == nil {
		return Contact{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return Contact{}, fmt.Errorf("contact dn: %w", err)
	}
	c := Contact{DN: entry.DN}
	if err := decodeOptionalGUIDAndSID(entry, &c.GUID, nil); err != nil {
		return Contact{}, err
	}
	if err := decodeStringFields(entry, []stringFieldSpec{
		{schema.AttrCN, &c.CN},
		{schema.AttrDisplayName, &c.DisplayName},
		{attrMail, &c.Mail},
		{attrTargetAddress, &c.TargetAddress},
		{attrDepartment, &c.Department},
		{attrTitle, &c.Title},
	}); err != nil {
		return Contact{}, err
	}
	return c, nil
}

// ListContacts returns all contact objects under baseDN, sorted by CN then DN.
func ListContacts(ctx context.Context, searcher Searcher, baseDN string) ([]Contact, error) {
	entries, err := searchSubtreeEntries(ctx, searcher, baseDN, ldap.ScopeWholeSubtree, "(&(objectCategory=person)(objectClass=contact))", DefaultContactAttributes())
	if err != nil {
		return nil, err
	}
	out := make([]Contact, 0, len(entries))
	for i := range entries {
		c, decErr := DecodeContact(&entries[i])
		if decErr != nil {
			return nil, fmt.Errorf("decode contact %q: %w", entries[i].DN, decErr)
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Contact) int {
		if d := cmp.Compare(strings.ToLower(a.CN), strings.ToLower(b.CN)); d != 0 {
			return d
		}
		return cmp.Compare(a.DN, b.DN)
	})
	return out, nil
}

// Site is a caller-owned projection of an AD site object under CN=Sites.
type Site struct {
	DN          string
	GUID        secdesc.GUID
	Name        string
	Description string
	Location    string
}

// DefaultSiteAttributes returns the attribute list projected by [DecodeSite].
func DefaultSiteAttributes() []string {
	return []string{schema.AttrObjectGUID, schema.AttrCN, attrDescription, attrLocation}
}

// DecodeSite decodes a [Site] from entry.
func DecodeSite(entry *adldap.Entry) (Site, error) {
	if entry == nil {
		return Site{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return Site{}, fmt.Errorf("site dn: %w", err)
	}
	s := Site{DN: entry.DN}
	if err := decodeOptionalGUIDAndSID(entry, &s.GUID, nil); err != nil {
		return Site{}, err
	}
	if err := decodeStringFields(entry, []stringFieldSpec{
		{schema.AttrCN, &s.Name},
		{attrDescription, &s.Description},
		{attrLocation, &s.Location},
	}); err != nil {
		return Site{}, err
	}
	return s, nil
}

// ListSites returns all AD sites under CN=Sites,<configNamingContext>, sorted by Name.
func ListSites(ctx context.Context, searcher Searcher, configNamingContext string) ([]Site, error) {
	if err := validateDirectoryDN(configNamingContext); err != nil {
		return nil, fmt.Errorf("list sites configurationNamingContext: %w", err)
	}
	entries, err := searchSubtreeEntries(ctx, searcher, sitesRDNPrefix+configNamingContext, ldap.ScopeSingleLevel, "(objectClass=site)", DefaultSiteAttributes())
	if err != nil {
		return nil, err
	}
	out := make([]Site, 0, len(entries))
	for i := range entries {
		s, decErr := DecodeSite(&entries[i])
		if decErr != nil {
			return nil, fmt.Errorf("decode site %q: %w", entries[i].DN, decErr)
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Site) int {
		return cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name))
	})
	return out, nil
}

// Subnet is a caller-owned projection of an AD subnet object under CN=Subnets,CN=Sites.
type Subnet struct {
	DN          string
	GUID        secdesc.GUID
	CIDR        string
	SiteObject  string
	SiteName    string
	Description string
	Location    string
}

// DefaultSubnetAttributes returns the attribute list projected by [DecodeSubnet].
func DefaultSubnetAttributes() []string {
	return []string{schema.AttrObjectGUID, schema.AttrCN, attrSiteObject, attrDescription, attrLocation}
}

// DecodeSubnet decodes a [Subnet] from entry, deriving SiteName from SiteObject's leaf RDN.
func DecodeSubnet(entry *adldap.Entry) (Subnet, error) {
	if entry == nil {
		return Subnet{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return Subnet{}, fmt.Errorf("subnet dn: %w", err)
	}
	s := Subnet{DN: entry.DN}
	if err := decodeOptionalGUIDAndSID(entry, &s.GUID, nil); err != nil {
		return Subnet{}, err
	}
	if err := decodeStringFields(entry, []stringFieldSpec{
		{schema.AttrCN, &s.CIDR},
		{attrSiteObject, &s.SiteObject},
		{attrDescription, &s.Description},
		{attrLocation, &s.Location},
	}); err != nil {
		return Subnet{}, err
	}
	if s.SiteObject != "" {
		if parsed, pErr := adldap.ParseDN(s.SiteObject); pErr == nil {
			if rdns := parsed.RDNs(); len(rdns) > 0 && len(rdns[0].Attributes) == 1 {
				s.SiteName = rdns[0].Attributes[0].Value
			}
		}
	}
	return s, nil
}

// ListSubnets returns all AD subnets under CN=Subnets,CN=Sites,<configNamingContext>, sorted by CIDR.
func ListSubnets(ctx context.Context, searcher Searcher, configNamingContext string) ([]Subnet, error) {
	if err := validateDirectoryDN(configNamingContext); err != nil {
		return nil, fmt.Errorf("list subnets configurationNamingContext: %w", err)
	}
	entries, err := searchSubtreeEntries(ctx, searcher, subnetsRDNPrefix+configNamingContext, ldap.ScopeSingleLevel, "(objectClass=subnet)", DefaultSubnetAttributes())
	if err != nil {
		return nil, err
	}
	out := make([]Subnet, 0, len(entries))
	for i := range entries {
		s, decErr := DecodeSubnet(&entries[i])
		if decErr != nil {
			return nil, fmt.Errorf("decode subnet %q: %w", entries[i].DN, decErr)
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b Subnet) int {
		return cmp.Compare(strings.ToLower(a.CIDR), strings.ToLower(b.CIDR))
	})
	return out, nil
}

// Netgroup is a caller-owned projection of an RFC 2307 nisNetgroup object.
type Netgroup struct {
	DN              string
	GUID            secdesc.GUID
	CN              string
	Description     string
	Triples         []string
	MemberNetgroups []string
}

// DefaultNetgroupAttributes returns the attribute list projected by [DecodeNetgroup].
func DefaultNetgroupAttributes() []string {
	return []string{
		schema.AttrObjectGUID,
		schema.AttrCN,
		attrDescription,
		attrNISNetgroupTriple,
		attrMemberNISNetgroup,
	}
}

// DecodeNetgroup decodes a [Netgroup] from entry.
func DecodeNetgroup(entry *adldap.Entry) (Netgroup, error) {
	if entry == nil {
		return Netgroup{}, ErrMalformed
	}
	if err := validateDirectoryDN(entry.DN); err != nil {
		return Netgroup{}, fmt.Errorf("netgroup dn: %w", err)
	}
	n := Netgroup{DN: entry.DN}
	if err := decodeOptionalGUIDAndSID(entry, &n.GUID, nil); err != nil {
		return Netgroup{}, err
	}
	if err := decodeStringFields(entry, []stringFieldSpec{
		{schema.AttrCN, &n.CN},
		{attrDescription, &n.Description},
	}); err != nil {
		return Netgroup{}, err
	}
	triples, err := enrollmentStringList(entry, attrNISNetgroupTriple)
	if err != nil {
		return Netgroup{}, fmt.Errorf("netgroup %s: %w", attrNISNetgroupTriple, err)
	}
	members, err := enrollmentStringList(entry, attrMemberNISNetgroup)
	if err != nil {
		return Netgroup{}, fmt.Errorf("netgroup %s: %w", attrMemberNISNetgroup, err)
	}
	n.Triples = slices.Clone(triples)
	n.MemberNetgroups = slices.Clone(members)
	return n, nil
}

// ListNetgroups returns all nisNetgroup objects under baseDN, sorted by CN.
func ListNetgroups(ctx context.Context, searcher Searcher, baseDN string) ([]Netgroup, error) {
	entries, err := searchSubtreeEntries(ctx, searcher, baseDN, ldap.ScopeWholeSubtree, "(objectClass=nisNetgroup)", DefaultNetgroupAttributes())
	if err != nil {
		return nil, err
	}
	out := make([]Netgroup, 0, len(entries))
	for i := range entries {
		n, decErr := DecodeNetgroup(&entries[i])
		if decErr != nil {
			return nil, fmt.Errorf("decode netgroup %q: %w", entries[i].DN, decErr)
		}
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b Netgroup) int {
		return cmp.Compare(strings.ToLower(a.CN), strings.ToLower(b.CN))
	})
	return out, nil
}
