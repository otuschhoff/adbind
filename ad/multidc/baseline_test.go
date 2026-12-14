package multidc_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/multidc"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
)

func testBaselineEntry(dn, account, accountType string, id byte, sidText string, classes ...string) adldap.Entry {
	guid := secdesc.GUID{id}
	sid, err := secdesc.ParseSID(sidText)
	if err != nil {
		panic(err)
	}
	sidBytes, err := secdesc.EncodeSID(sid)
	if err != nil {
		panic(err)
	}
	classVals := make([][]byte, len(classes))
	for i, c := range classes {
		classVals[i] = []byte(c)
	}
	return adldap.Entry{
		DN: dn,
		Attributes: []adldap.Attribute{
			{Name: schema.AttrObjectGUID, Values: [][]byte{guid.Bytes()}},
			{Name: schema.AttrObjectSID, Values: [][]byte{sidBytes}},
			{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte(account)}},
			{Name: "sAMAccountType", Values: [][]byte{[]byte(accountType)}},
			{Name: "objectClass", Values: classVals},
		},
	}
}

func TestReadDesiredStateBaseline(t *testing.T) {
	t.Parallel()
	const (
		domainBase = "DC=example,DC=test"
		groupBase  = "OU=Groups," + domainBase
		groupDN    = "CN=Ops," + groupBase
		userDN     = "CN=Alice," + domainBase
		compDN     = "CN=PC1," + domainBase
		localSID   = "S-1-5-21-1-2-3"
	)
	groupGUID := secdesc.GUID{1}.String()
	userGUID := secdesc.GUID{2}.String()
	groupEntry := testBaselineEntry(groupDN, "res_ops", "268435456", 1, localSID+"-1001", "top", "group")
	groupEntry.Attributes = append(groupEntry.Attributes,
		adldap.Attribute{Name: "adminCount", Values: [][]byte{[]byte("0")}},
		adldap.Attribute{Name: "isCriticalSystemObject", Values: [][]byte{[]byte("FALSE")}},
	)
	userEntry := testBaselineEntry(userDN, "alice", "805306368", 2, localSID+"-1002", "top", "person", "organizationalPerson", "user")
	compEntry := testBaselineEntry(compDN, "PC1$", "805306369", 3, localSID+"-1003", "top", "person", "organizationalPerson", "user", "computer")

	for _, tt := range []struct {
		name    string
		fault   string
		wantErr bool
	}{
		{name: "ranged user plus preserved computer"},
		{name: "usn changed during classification", fault: "usn", wantErr: true},
		{name: "link renamed without usn change", fault: "rename", wantErr: true},
		{name: "cross domain link", fault: "foreign", wantErr: true},
		{name: "unknown member object", fault: "unknown", wantErr: true},
		{name: "query error propagates", fault: "queryerr", wantErr: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			classified := false
			sentinelErr := errors.New("controller unreachable")
			q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
				if tt.fault == "queryerr" {
					return nil, sentinelErr
				}
				switch {
				case adldap.EqualDN(req.BaseDN, groupDN):
					row := groupEntry
					row.Attributes = slices.Clone(row.Attributes)
					usn := "100"
					if classified && tt.fault == "usn" {
						usn = "101"
					}
					switch {
					case slices.Contains(req.Attributes, schema.AttrMember):
						row.Attributes = append(row.Attributes, adldap.Attribute{Name: "member;range=0-0", Values: [][]byte{[]byte(userDN)}})
					case slices.Contains(req.Attributes, "member;range=1-*"):
						dn := compDN
						if tt.fault == "foreign" {
							dn = "CN=PC1,DC=other,DC=test"
						}
						if classified && tt.fault == "rename" {
							dn = "CN=RenamedPC," + domainBase
						}
						row.Attributes = append(row.Attributes, adldap.Attribute{Name: "member;range=1-*", Values: [][]byte{[]byte(dn)}})
					}
					row.Attributes = append(row.Attributes, adldap.Attribute{Name: "uSNChanged", Values: [][]byte{[]byte(usn)}})
					return []adldap.Entry{row}, nil
				case adldap.EqualDN(req.BaseDN, userDN):
					if tt.fault == "unknown" {
						return nil, nil
					}
					return []adldap.Entry{userEntry}, nil
				case adldap.EqualDN(req.BaseDN, compDN):
					classified = true
					return []adldap.Entry{compEntry}, nil
				default:
					t.Fatalf("unexpected query: %#v", req)
					return nil, nil
				}
			})

			got, err := multidc.ReadDesiredStateBaseline(
				t.Context(), q,
				multidc.Identity{GUID: groupGUID, DN: groupDN, Account: "res_ops"},
				multidc.DesiredStateBaselineOptions{
					DomainBaseDN: domainBase,
					GroupBaseDN:  groupBase,
					LocalSID:     localSID,
					MaxLinks:     10,
				},
			)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ReadDesiredStateBaseline() = %#v, %v", got, err)
			}
			if tt.fault == "queryerr" && !errors.Is(err, sentinelErr) {
				t.Fatalf("expected wrapped sentinelErr, got %v", err)
			}
			if !tt.wantErr && (got.OtherCount != 1 || len(got.Users) != 1 || got.Users[0].GUID != userGUID) {
				t.Fatalf("unexpected baseline: %#v", got)
			}
		})
	}
}

func TestClassifyDesiredStateLink(t *testing.T) {
	t.Parallel()
	const (
		domainBase = "DC=example,DC=test"
		localSID   = "S-1-5-21-1-2-3"
		foreignSID = "S-1-5-21-1-2-4"
	)
	base, err := adldap.ParseDN(domainBase)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name        string
		accountType string
		classes     []string
		sid         string
		wantManaged bool
		wantKnown   bool
	}{
		{name: "local user", accountType: "805306368", classes: []string{"person", "user"}, sid: localSID + "-1002", wantManaged: true, wantKnown: true},
		{name: "foreign user", accountType: "805306368", classes: []string{"person", "user"}, sid: foreignSID + "-1002", wantManaged: true, wantKnown: false},
		{name: "local nested group", accountType: "268435456", classes: []string{"group"}, sid: localSID + "-1002", wantManaged: true, wantKnown: true},
		{name: "foreign nested group", accountType: "268435456", classes: []string{"group"}, sid: foreignSID + "-1002", wantManaged: false, wantKnown: false},
		{name: "computer", accountType: "805306369", classes: []string{"person", "user", "computer"}, sid: localSID + "-1002", wantManaged: false, wantKnown: true},
		{name: "unknown type", accountType: "805306369", classes: []string{"person", "user"}, sid: localSID + "-1002", wantManaged: false, wantKnown: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			entry := testBaselineEntry("CN=Alice,"+domainBase, "alice", tt.accountType, 2, tt.sid, tt.classes...)
			_, managed, known := multidc.ClassifyDesiredStateLink(&entry, base, localSID)
			if managed != tt.wantManaged || known != tt.wantKnown {
				t.Fatalf("ClassifyDesiredStateLink() = managed:%t known:%t, want %t %t", managed, known, tt.wantManaged, tt.wantKnown)
			}
		})
	}
}
