package directory_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/ldap/v3"
)

func TestTypedObjectProjections(t *testing.T) {
	t.Parallel()

	sid, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	sidWire, _ := secdesc.EncodeSID(sid)
	guidWire := []byte{0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29}

	// UserDetails
	userEntry := &adldap.Entry{
		DN: "CN=Alice,OU=Users,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			enrollmentAttr(schema.AttrObjectGUID, guidWire),
			enrollmentAttr(schema.AttrObjectSID, sidWire),
			enrollmentTextAttr("cn", "Alice"),
			enrollmentTextAttr("sAMAccountName", "alice"),
			enrollmentTextAttr("userPrincipalName", "alice@example.test"),
			enrollmentTextAttr("userAccountControl", "512"),
			enrollmentTextAttr("primaryGroupID", "513"),
			enrollmentTextAttr("accountExpires", "9223372036854775807"),
			enrollmentTextAttr("lockoutTime", "133801632000000000"),
			enrollmentTextAttr("whenCreated", "20261210091530.0Z"),
			enrollmentTextAttr("uidNumber", "10001"),
			enrollmentTextAttr("gidNumber", "10001"),
			enrollmentTextAttr("loginShell", "/bin/bash"),
		},
	}
	u, err := directory.DecodeUserDetails(userEntry)
	if err != nil {
		t.Fatalf("DecodeUserDetails: %v", err)
	}
	if !u.Enabled() || !u.Locked() || !u.AccountExpiresNever || u.UIDNumber == nil || *u.UIDNumber != 10001 || u.LoginShell != "/bin/bash" {
		t.Fatalf("unexpected UserDetails: %+v", u)
	}

	// GroupDetails (signed negative groupType = Global Security)
	grpEntry := &adldap.Entry{
		DN: "CN=Admins,OU=Groups,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			enrollmentAttr(schema.AttrObjectGUID, guidWire),
			enrollmentAttr(schema.AttrObjectSID, sidWire),
			enrollmentTextAttr("cn", "Admins"),
			enrollmentTextAttr("sAMAccountName", "admins"),
			enrollmentTextAttr("groupType", "-2147483646"),
			enrollmentTextAttr("gidNumber", "20001"),
		},
	}
	g, err := directory.DecodeGroupDetails(grpEntry)
	if err != nil || g.Scope != directory.GroupScopeGlobal || g.Category != directory.GroupCategorySecurity || g.GIDNumber == nil || *g.GIDNumber != 20001 {
		t.Fatalf("DecodeGroupDetails = (%+v, %v)", g, err)
	}

	// Computer
	compEntry := &adldap.Entry{
		DN: "CN=WS01,OU=Workstations,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			enrollmentAttr(schema.AttrObjectGUID, guidWire),
			enrollmentAttr(schema.AttrObjectSID, sidWire),
			enrollmentTextAttr("sAMAccountName", "WS01$"),
			enrollmentTextAttr("dNSHostName", "ws01.example.test"),
			enrollmentTextAttr("servicePrincipalName", "HOST/ws01.example.test", "HOST/WS01"),
		},
	}
	c, err := directory.DecodeComputer(compEntry)
	if err != nil || c.DNSHostName != "ws01.example.test" || len(c.ServicePrincipalNames) != 2 {
		t.Fatalf("DecodeComputer = (%+v, %v)", c, err)
	}

	// OrganizationalUnit, Contact, Site, Subnet, Netgroup
	ou, err := directory.DecodeOrganizationalUnit(&adldap.Entry{
		DN:         "OU=Eng,DC=example,DC=test",
		Attributes: []adldap.Attribute{enrollmentAttr(schema.AttrObjectGUID, guidWire), enrollmentTextAttr("name", "Eng")},
	})
	if err != nil || ou.Name != "Eng" {
		t.Fatalf("DecodeOrganizationalUnit = (%+v, %v)", ou, err)
	}

	contact, err := directory.DecodeContact(&adldap.Entry{
		DN:         "CN=Ext,OU=Contacts,DC=example,DC=test",
		Attributes: []adldap.Attribute{enrollmentTextAttr("cn", "Ext"), enrollmentTextAttr("targetAddress", "SMTP:ext@partner.test")},
	})
	if err != nil || contact.TargetAddress != "SMTP:ext@partner.test" {
		t.Fatalf("DecodeContact = (%+v, %v)", contact, err)
	}

	site, err := directory.DecodeSite(&adldap.Entry{
		DN:         "CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=test",
		Attributes: []adldap.Attribute{enrollmentTextAttr("cn", "HQ"), enrollmentTextAttr("location", "Berlin")},
	})
	if err != nil || site.Name != "HQ" || site.Location != "Berlin" {
		t.Fatalf("DecodeSite = (%+v, %v)", site, err)
	}

	subnet, err := directory.DecodeSubnet(&adldap.Entry{
		DN: "CN=198.51.100.0/24,CN=Subnets,CN=Sites,CN=Configuration,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			enrollmentTextAttr("cn", "198.51.100.0/24"),
			enrollmentTextAttr("siteObject", "CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=test"),
		},
	})
	if err != nil || subnet.CIDR != "198.51.100.0/24" || subnet.SiteName != "HQ" {
		t.Fatalf("DecodeSubnet = (%+v, %v)", subnet, err)
	}

	ng, err := directory.DecodeNetgroup(&adldap.Entry{
		DN: "CN=db-hosts,OU=Netgroups,DC=example,DC=test",
		Attributes: []adldap.Attribute{
			enrollmentTextAttr("cn", "db-hosts"),
			enrollmentTextAttr("nisNetgroupTriple", "(db01,,example.test)", "(db02,,example.test)"),
			enrollmentTextAttr("memberNisNetgroup", "sub-hosts"),
		},
	})
	if err != nil || !reflect.DeepEqual(ng.Triples, []string{"(db01,,example.test)", "(db02,,example.test)"}) || len(ng.MemberNetgroups) != 1 {
		t.Fatalf("DecodeNetgroup = (%+v, %v)", ng, err)
	}
}

func TestListDomainControllersWithSites(t *testing.T) {
	t.Parallel()

	searcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		if strings.HasPrefix(req.BaseDN, "CN=Sites,") {
			return []adldap.Entry{{
				DN: "CN=DC01,CN=Servers,CN=HQ-Site,CN=Sites,CN=Configuration,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					enrollmentTextAttr("cn", "DC01"),
					enrollmentTextAttr("dNSHostName", "dc01.example.test"),
				},
			}}, nil
		}
		return []adldap.Entry{{
			DN: "CN=DC01,OU=Domain Controllers,DC=example,DC=test",
			Attributes: []adldap.Attribute{
				enrollmentTextAttr("cn", "DC01"),
				enrollmentTextAttr("dNSHostName", "dc01.example.test"),
				enrollmentTextAttr("primaryGroupID", "516"),
				enrollmentTextAttr("userAccountControl", "532480"),
			},
		}}, nil
	})
	dcs, err := directory.ListDomainControllersWithSites(t.Context(), searcher, "DC=example,DC=test", "CN=Configuration,DC=example,DC=test")
	if err != nil || len(dcs) != 1 || dcs[0].Site != "HQ-Site" || !dcs[0].IsWritable {
		t.Fatalf("ListDomainControllersWithSites = (%+v, %v)", dcs, err)
	}
}
