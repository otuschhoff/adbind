package domain

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/domaininfo"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

func queryMetadataEntry(client *ldapclient.ADClient, base string, attributes []string) (*ldap.Entry, error) {
	result, err := client.Search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, ldap.NeverDerefAliases,
		1, 0, false, "(objectClass=*)", attributes, nil))
	if err != nil {
		return nil, fmt.Errorf("search metadata base object: %w", err)
	}
	if result == nil || len(result.Entries) != 1 || result.Entries[0] == nil {
		return nil, errors.New("directory metadata requires exactly one base entry")
	}
	expected, err := adldap.ParseDN(base)
	if err != nil {
		return nil, fmt.Errorf("parse expected metadata base DN: %w", err)
	}
	actual, err := adldap.ParseDN(result.Entries[0].DN)
	if err != nil || !actual.EqualFold(expected) {
		return nil, errors.New("directory metadata entry does not match the requested base DN")
	}
	return result.Entries[0], nil
}

func readQueryDomain(client *ldapclient.ADClient, dnsName string) (*ldap.Entry, *ldap.Entry, identityquery.DomainProperties, error) {
	root, err := queryMetadataEntry(client, "", []string{
		schema.RootDSEDefaultNamingContext, schema.RootDSERootDomainNamingContext,
		"supportedCapabilities", schema.RootDSEDNSHostName, "serverName",
	})
	if err != nil {
		return nil, nil, identityquery.DomainProperties{}, err
	}
	base, err := ldapattr.SingleAttribute(root, schema.RootDSEDefaultNamingContext)
	if err != nil {
		return nil, nil, identityquery.DomainProperties{}, fmt.Errorf("read default naming context: %w", err)
	}
	actual, err := adldap.ParseDN(base)
	if err != nil {
		return nil, nil, identityquery.DomainProperties{}, fmt.Errorf("parse default naming context: %w", err)
	}
	expected, err := adldap.ParseDN(domaininfo.DomainToBaseDN(dnsName))
	if err != nil || !actual.EqualFold(expected) {
		return nil, nil, identityquery.DomainProperties{}, errors.New("rootDSE domain does not match the query owner")
	}
	ad := false
	for _, capability := range root.GetAttributeValues("supportedCapabilities") {
		ad = ad || capability == "1.2.840.113556.1.4.800"
	}
	if !ad {
		return nil, nil, identityquery.DomainProperties{}, errors.New("rootDSE does not advertise Active Directory capability")
	}
	entry, err := queryMetadataEntry(client, base, []string{attrObjectClass, "nTMixedDomain", schema.AttrObjectGUID})
	if err != nil {
		return nil, nil, identityquery.DomainProperties{}, err
	}
	mixed, err := ldapattr.SingleAttribute(entry, "nTMixedDomain")
	if err != nil {
		return nil, nil, identityquery.DomainProperties{}, fmt.Errorf("read domain mode: %w", err)
	}
	if !containsFold(entry.GetAttributeValues(attrObjectClass), "domainDNS") || mixed != "0" && mixed != "1" {
		return nil, nil, identityquery.DomainProperties{}, errors.New("domain object has invalid class or native-mode fact")
	}
	return root, entry, identityquery.DomainProperties{ActiveDirectory: true, NativeMode: mixed == "0"}, nil
}

// GetQueryDomainProperties reads the joined domain's properties directly from LDAP.
func (d *Domain) GetQueryDomainProperties() (identityquery.DomainProperties, error) {
	read, err := withLDAPFailoverTimed(d, "native domain properties", "", func(client *ldapclient.ADClient) (identityquery.DomainProperties, error) {
		_, _, properties, err := readQueryDomain(client, d.dnsDomain)
		return properties, err
	})
	return read.value, err
}

// GetQueryController reads the responding controller's metadata from LDAP
// RootDSE and the joined domain object.
func (d *Domain) GetQueryController() (identityquery.ControllerInfo, error) {
	read, err := withLDAPFailoverTimed(d, "native controller metadata", "", func(client *ldapclient.ADClient) (identityquery.ControllerInfo, error) {
		root, entry, _, err := readQueryDomain(client, d.dnsDomain)
		if err != nil {
			return identityquery.ControllerInfo{}, err
		}
		host, err := ldapattr.SingleAttribute(root, schema.RootDSEDNSHostName)
		if err != nil {
			return identityquery.ControllerInfo{}, fmt.Errorf("read controller hostname: %w", err)
		}
		forestDN, err := ldapattr.SingleAttribute(root, schema.RootDSERootDomainNamingContext)
		if err != nil {
			return identityquery.ControllerInfo{}, fmt.Errorf("read controller forest root: %w", err)
		}
		forest, err := queryDNSFromDN(forestDN)
		if err != nil {
			return identityquery.ControllerInfo{}, err
		}
		guids := entry.GetRawAttributeValues(schema.AttrObjectGUID)
		if len(guids) != 1 || len(guids[0]) != 16 {
			return identityquery.ControllerInfo{}, errors.New("domain GUID is missing, ambiguous or malformed")
		}
		info := identityquery.ControllerInfo{
			Hostname: strings.TrimSuffix(host, "."), Domain: d.dnsDomain,
			Forest: forest, DomainGUID: ldapattr.FormatGUID(guids[0]),
		}
		info.ServerSite, err = queryRootDSESite(root)
		if err != nil {
			return identityquery.ControllerInfo{}, err
		}
		info.Address, err = d.queryControllerAddress(info.Hostname)
		if err != nil {
			return identityquery.ControllerInfo{}, err
		}
		return info, nil
	})
	return read.value, err
}

func queryRootDSESite(root *ldap.Entry) (string, error) {
	serverNames := root.GetAttributeValues("serverName")
	switch len(serverNames) {
	case 0:
		return "", nil
	case 1:
		return queryServerSite(serverNames[0])
	default:
		return "", errors.New("rootDSE server DN is ambiguous")
	}
}

func (d *Domain) queryControllerAddress(host string) (netip.Addr, error) {
	controllers, err := d.GetLdapDCs()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, controller := range controllers {
		if strings.EqualFold(strings.TrimSuffix(controller.FQDN, "."), host) && len(controller.IPs) > 0 {
			return controller.IPs[0], nil
		}
	}
	return netip.Addr{}, fmt.Errorf("LDAP controller %q has no owned discovery address", host)
}

func queryDNSFromDN(raw string) (string, error) {
	dn, err := adldap.ParseDN(raw)
	if err != nil {
		return "", fmt.Errorf("parse forest root DN: %w", err)
	}
	rdns := dn.RDNs()
	labels := make([]string, 0, len(rdns))
	for _, rdn := range rdns {
		if len(rdn.Attributes) != 1 || !strings.EqualFold(rdn.Attributes[0].Type, "DC") || rdn.Attributes[0].Value == "" {
			return "", errors.New("forest root DN is not a DNS naming context")
		}
		labels = append(labels, rdn.Attributes[0].Value)
	}
	if len(labels) == 0 {
		return "", errors.New("forest root DN is empty")
	}
	return strings.Join(labels, "."), nil
}

func queryServerSite(raw string) (string, error) {
	dn, err := adldap.ParseDN(raw)
	if err != nil {
		return "", fmt.Errorf("parse server site DN: %w", err)
	}
	rdns := dn.RDNs()
	if len(rdns) < 4 {
		return "", errors.New("server DN has no directory site")
	}
	for _, rdn := range rdns[:4] {
		if len(rdn.Attributes) != 1 || !strings.EqualFold(rdn.Attributes[0].Type, "CN") {
			return "", errors.New("server DN site path is malformed")
		}
	}
	if !strings.EqualFold(rdns[1].Attributes[0].Value, "Servers") ||
		!strings.EqualFold(rdns[3].Attributes[0].Value, "Sites") || rdns[2].Attributes[0].Value == "" {
		return "", errors.New("server DN site path is malformed")
	}
	return rdns[2].Attributes[0].Value, nil
}
