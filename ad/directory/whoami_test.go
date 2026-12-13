package directory_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func TestWhoAmIWithDelegationAndNesting(t *testing.T) {
	t.Parallel()

	const (
		domainBase   = "DC=example,DC=test"
		resourceBase = "OU=Resources,DC=example,DC=test"
		aliceDN      = "CN=Alice,DC=example,DC=test"
		adminDN      = "CN=adm_ops,DC=example,DC=test"
		resADN       = "CN=res_a,OU=Resources,DC=example,DC=test"
		resBDN       = "CN=res_b,OU=Resources,DC=example,DC=test"
	)

	aliceSID, _ := secdesc.ParseSID("S-1-5-21-1-2-3-1001")
	aliceSIDWire, _ := secdesc.EncodeSID(aliceSID)
	adminSID, _ := secdesc.ParseSID("S-1-5-21-1-2-3-2001")
	adminSIDWire, _ := secdesc.EncodeSID(adminSID)
	resASID, _ := secdesc.ParseSID("S-1-5-21-1-2-3-3001")
	resASIDWire, _ := secdesc.EncodeSID(resASID)
	resBSID, _ := secdesc.ParseSID("S-1-5-21-1-2-3-3002")
	resBSIDWire, _ := secdesc.EncodeSID(resBSID)

	aliceGUID := secdesc.GUID{1}
	resAGUID := secdesc.GUID{2}
	resBGUID := secdesc.GUID{3}

	memberGUID := secdesc.SchemaGUIDMember
	allowACE := secdesc.NewACE(false, secdesc.RightWriteProperty, adminSID, &memberGUID, nil)
	daclWire, err := secdesc.Encode(secdesc.BuildDACL(secdesc.ControlSelfRelative|secdesc.ControlDACLPresent, []secdesc.ACE{allowACE}))
	if err != nil {
		t.Fatal(err)
	}

	q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		switch {
		case strings.EqualFold(req.BaseDN, domainBase) && slices.Contains(req.Attributes, "userPrincipalName"):
			return []adldap.Entry{{
				DN: aliceDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
					{Name: "userPrincipalName", Values: [][]byte{[]byte("alice@example.test")}},
					{Name: schema.AttrObjectSID, Values: [][]byte{aliceSIDWire}},
					{Name: schema.AttrObjectGUID, Values: [][]byte{aliceGUID.Bytes()}},
				},
			}}, nil
		case strings.EqualFold(req.BaseDN, aliceDN) && req.Scope == adldap.ScopeBaseObject:
			return []adldap.Entry{{
				DN: aliceDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{aliceGUID.Bytes()}},
					{Name: "tokenGroups", Values: [][]byte{adminSIDWire}},
				},
			}}, nil
		case strings.EqualFold(req.BaseDN, domainBase) && slices.Contains(req.Attributes, "groupType"):
			return []adldap.Entry{{
				DN: adminDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("adm_ops")}},
					{Name: schema.AttrObjectSID, Values: [][]byte{adminSIDWire}},
					{Name: "groupType", Values: [][]byte{[]byte("-2147483646")}},
				},
			}}, nil
		case strings.EqualFold(req.BaseDN, resourceBase) && req.Scope == adldap.ScopeWholeSubtree:
			return []adldap.Entry{
				{
					DN: resADN,
					Attributes: []adldap.Attribute{
						{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_a")}},
						{Name: schema.AttrObjectSID, Values: [][]byte{resASIDWire}},
						{Name: "managedBy", Values: [][]byte{[]byte(adminDN)}},
					},
				},
				{
					DN: resBDN,
					Attributes: []adldap.Attribute{
						{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_b")}},
						{Name: schema.AttrObjectSID, Values: [][]byte{resBSIDWire}},
						{Name: "managedBy", Values: [][]byte{[]byte(adminDN)}},
					},
				},
			}, nil
		case strings.EqualFold(req.BaseDN, resADN) && slices.Contains(req.Attributes, "nTSecurityDescriptor"):
			return []adldap.Entry{{
				DN: resADN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_a")}},
					{Name: schema.AttrObjectSID, Values: [][]byte{resASIDWire}},
					{Name: "managedBy", Values: [][]byte{[]byte(adminDN)}},
					{Name: "nTSecurityDescriptor", Values: [][]byte{daclWire}},
				},
			}}, nil
		case strings.EqualFold(req.BaseDN, resBDN) && slices.Contains(req.Attributes, "nTSecurityDescriptor"):
			return []adldap.Entry{{
				DN: resBDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("res_b")}},
					{Name: schema.AttrObjectSID, Values: [][]byte{resBSIDWire}},
					{Name: "managedBy", Values: [][]byte{[]byte(adminDN)}},
					{Name: "nTSecurityDescriptor", Values: [][]byte{daclWire}},
				},
			}}, nil
		case strings.EqualFold(req.BaseDN, resADN) && slices.Contains(req.Attributes, schema.AttrMemberOf):
			return []adldap.Entry{{
				DN: resADN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{resAGUID.Bytes()}},
					{Name: schema.AttrObjectSID, Values: [][]byte{resASIDWire}},
					{Name: schema.AttrMemberOf, Values: [][]byte{[]byte(resBDN)}},
				},
			}}, nil
		case strings.EqualFold(req.BaseDN, resBDN) && slices.Contains(req.Attributes, schema.AttrMemberOf):
			return []adldap.Entry{{
				DN: resBDN,
				Attributes: []adldap.Attribute{
					{Name: schema.AttrObjectGUID, Values: [][]byte{resBGUID.Bytes()}},
					{Name: schema.AttrObjectSID, Values: [][]byte{resBSIDWire}},
				},
			}}, nil
		default:
			t.Fatalf("unexpected query: %+v", req)
			return nil, nil
		}
	})

	rep := directory.WhoAmI(t.Context(), q, domainBase, "alice@EXAMPLE.TEST", "EXAMPLE.TEST", directory.WhoAmIOptions{
		ResourceBaseDN:    resourceBase,
		InspectDelegation: true,
		AdminGroupFilter:  func(a string) bool { return strings.HasPrefix(strings.ToLower(a), "adm_") },
	})
	if !rep.Complete || rep.Account == nil || rep.Account.Account != "alice" {
		t.Fatalf("WhoAmI = %+v", rep)
	}
	if len(rep.AdminGroups) != 1 || len(rep.AdminGroups[0].Resources) != 2 {
		t.Fatalf("AdminGroups = %+v", rep.AdminGroups)
	}
	if rep.Nesting == nil || len(rep.Nesting.Links) != 1 || rep.Nesting.Links[0].MemberSID != resASID.String() || rep.Nesting.Links[0].ContainingSID != resBSID.String() {
		t.Fatalf("Nesting = %+v", rep.Nesting)
	}
}
