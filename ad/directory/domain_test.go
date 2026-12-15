package directory_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/ad/secdesc"
	"github.com/otuschhoff/ldap/v3"
)

func TestFunctionalLevelName(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"", ""},
		{"0", "Windows 2000"},
		{"2", "Windows Server 2003"},
		{"4", "Windows Server 2008 R2"},
		{"7", "Windows Server 2016"},
		{"10", "Windows Server 2025"},
		{"99", "Unknown (99)"},
	} {
		if got := directory.FunctionalLevelName(tc.raw); got != tc.want {
			t.Errorf("FunctionalLevelName(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestReadDomainMetadata(t *testing.T) {
	t.Parallel()

	domainSID, _ := secdesc.ParseSID("S-1-5-21-100-200-300")
	sidWire, _ := secdesc.EncodeSID(domainSID)
	guidWire := []byte{0x70, 0x95, 0x29, 0x00, 0x6d, 0x24, 0xd0, 0x11, 0xa7, 0x68, 0x00, 0xaa, 0x00, 0x6e, 0x05, 0x29}

	rootDSE := directory.RootDSEMetadata{
		DefaultNamingContext:       "DC=example,DC=test",
		ConfigurationNamingContext: "CN=Configuration,DC=example,DC=test",
	}

	var calls int
	searcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		calls++
		if calls == 1 {
			if req.BaseDN != rootDSE.DefaultNamingContext || req.Scope != ldap.ScopeBaseObject {
				t.Fatalf("unexpected domainDNS request: base=%q scope=%d", req.BaseDN, req.Scope)
			}
			return []adldap.Entry{{
				DN: rootDSE.DefaultNamingContext,
				Attributes: []adldap.Attribute{
					enrollmentAttr(schema.AttrObjectSID, sidWire),
					enrollmentAttr(schema.AttrObjectGUID, guidWire),
					enrollmentTextAttr("msDS-Behavior-Version", "7"),
					enrollmentTextAttr("minPwdLength", "12"),
					enrollmentTextAttr("pwdHistoryLength", "24"),
					enrollmentTextAttr("pwdProperties", "1"),
					enrollmentTextAttr("maxPwdAge", "-36288000000000"),
					enrollmentTextAttr("minPwdAge", "-864000000000"),
					enrollmentTextAttr("lockoutThreshold", "5"),
					enrollmentTextAttr("lockoutDuration", "-18000000000"),
					enrollmentTextAttr("lockOutObservationWindow", "-9223372036854775808"),
				},
			}}, nil
		}
		if req.BaseDN != "CN=Partitions,CN=Configuration,DC=example,DC=test" {
			t.Fatalf("unexpected crossRef base: %q", req.BaseDN)
		}
		return []adldap.Entry{{
			DN:         "CN=EXAMPLE,CN=Partitions,CN=Configuration,DC=example,DC=test",
			Attributes: []adldap.Attribute{enrollmentTextAttr("nETBIOSName", "EXAMPLE")},
		}}, nil
	})

	meta, err := directory.ReadDomainMetadata(t.Context(), searcher, rootDSE)
	if err != nil {
		t.Fatalf("ReadDomainMetadata: %v", err)
	}
	if meta.NetBIOSName != "EXAMPLE" ||
		meta.DomainSID.String() != "S-1-5-21-100-200-300" ||
		meta.DomainGUID.String() != "00299570-246d-11d0-a768-00aa006e0529" ||
		meta.FunctionalLevel != "7" ||
		meta.FunctionalLevelName != "Windows Server 2016" ||
		meta.MinPwdLength != 12 ||
		meta.PwdHistoryLength != 24 ||
		meta.PwdProperties != 1 ||
		meta.MaxPwdAge != 42*24*time.Hour ||
		meta.MinPwdAge != 24*time.Hour ||
		meta.LockoutThreshold != 5 ||
		meta.LockoutDuration != 30*time.Minute ||
		!meta.LockoutObservationWindowNever {
		t.Fatalf("unexpected DomainMetadata: %+v", meta)
	}

	// Missing CN=Partitions container should leave NetBIOSName empty without failing.
	noPartitions := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		if req.BaseDN == rootDSE.DefaultNamingContext {
			return []adldap.Entry{{
				DN: rootDSE.DefaultNamingContext,
				Attributes: []adldap.Attribute{
					enrollmentAttr(schema.AttrObjectSID, sidWire),
					enrollmentAttr(schema.AttrObjectGUID, guidWire),
				},
			}}, nil
		}
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, errors.New("no partitions"))
	})
	meta2, err := directory.ReadDomainMetadata(t.Context(), noPartitions, rootDSE)
	if err != nil || meta2.NetBIOSName != "" {
		t.Fatalf("noPartitions ReadDomainMetadata = (%+v, %v)", meta2, err)
	}
}

func TestListDomainControllers(t *testing.T) {
	t.Parallel()

	searcher := rootSearcher(func(_ context.Context, req *ldap.SearchRequest) ([]adldap.Entry, error) {
		if req.BaseDN != "DC=example,DC=test" || req.Scope != ldap.ScopeWholeSubtree {
			t.Fatalf("unexpected DC request: base=%q scope=%d", req.BaseDN, req.Scope)
		}
		return []adldap.Entry{
			{
				DN: "CN=RODC01,OU=Domain Controllers,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					enrollmentTextAttr("cn", "RODC01"),
					enrollmentTextAttr("sAMAccountName", "RODC01$"),
					enrollmentTextAttr("dNSHostName", "rodc01.example.test"),
					enrollmentTextAttr("primaryGroupID", "521"),
					enrollmentTextAttr("userAccountControl", "67112960"), // WORKSTATION_TRUST_ACCOUNT | PARTIAL_SECRETS_ACCOUNT
				},
			},
			{
				DN: "CN=DC01,OU=Domain Controllers,DC=example,DC=test",
				Attributes: []adldap.Attribute{
					enrollmentTextAttr("cn", "DC01"),
					enrollmentTextAttr("sAMAccountName", "DC01$"),
					enrollmentTextAttr("dNSHostName", "dc01.example.test"),
					enrollmentTextAttr("operatingSystem", "Windows Server 2022 Datacenter"),
					enrollmentTextAttr("primaryGroupID", "516"),
					enrollmentTextAttr("userAccountControl", "532480"), // SERVER_TRUST_ACCOUNT | TRUSTED_FOR_DELEGATION
				},
			},
		}, nil
	})

	dcs, err := directory.ListDomainControllers(t.Context(), searcher, "DC=example,DC=test")
	if err != nil {
		t.Fatalf("ListDomainControllers: %v", err)
	}
	if len(dcs) != 2 {
		t.Fatalf("len(dcs) = %d, want 2", len(dcs))
	}
	if dcs[0].Name != "DC01" || !dcs[0].IsWritable || dcs[0].IsRODC {
		t.Fatalf("expected writable DC01 first, got %+v", dcs[0])
	}
	if dcs[1].Name != "RODC01" || !dcs[1].IsRODC || dcs[1].IsWritable {
		t.Fatalf("expected RODC01 second, got %+v", dcs[1])
	}
}

func TestReadDomainSID(t *testing.T) {
	t.Parallel()

	wantSID, err := secdesc.ParseSID("S-1-5-21-100-200-300")
	if err != nil {
		t.Fatal(err)
	}
	wireSID, err := secdesc.EncodeSID(wantSID)
	if err != nil {
		t.Fatal(err)
	}
	q := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if req.Scope != adldap.ScopeBaseObject || req.Filter != "(objectClass=domainDNS)" {
			t.Fatalf("unexpected request: %+v", req)
		}
		return []adldap.Entry{{
			DN:         req.BaseDN,
			Attributes: []adldap.Attribute{{Name: schema.AttrObjectSID, Values: [][]byte{wireSID}}},
		}}, nil
	})
	got, err := directory.ReadDomainSID(t.Context(), q, "DC=example,DC=test")
	if err != nil || got.String() != wantSID.String() {
		t.Fatalf("ReadDomainSID = (%v, %v), want %v", got, err, wantSID)
	}

	// Non-domain SID (e.g. builtin Everyone) must be rejected.
	everyone, _ := secdesc.ParseSID("S-1-1-0")
	everyoneWire, _ := secdesc.EncodeSID(everyone)
	badQ := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		return []adldap.Entry{{
			DN:         req.BaseDN,
			Attributes: []adldap.Attribute{{Name: schema.AttrObjectSID, Values: [][]byte{everyoneWire}}},
		}}, nil
	})
	if _, sidErr := directory.ReadDomainSID(t.Context(), badQ, "DC=example,DC=test"); !errors.Is(sidErr, directory.ErrMalformed) {
		t.Fatalf("bad domain SID err = %v, want ErrMalformed", sidErr)
	}

	meta := directory.DomainMetadata{
		MinPwdLength:     12,
		PwdHistoryLength: 24,
		MaxPwdAge:        90 * 24 * time.Hour,
		LockoutThreshold: 5,
		LockoutDuration:  30 * time.Minute,
	}
	if got := meta.FormatPasswordPolicy(); got != "minLen=12, history=24, maxAge=90d, lockout=5/30m" {
		t.Fatalf("FormatPasswordPolicy = %q", got)
	}

	baseDN, err := adldap.ParseDN("DC=example,DC=test")
	if err != nil {
		t.Fatal(err)
	}
	local, foreign, invalid := directory.PartitionDNsByDomain(baseDN, []string{
		"CN=Alice,OU=Users,DC=example,DC=test",
		"cn=alice,ou=users,dc=example,dc=test",
		"CN=Foreign,DC=other,DC=test",
		"not a dn",
	})
	if len(local) != 1 || len(foreign) != 1 || len(invalid) != 1 {
		t.Fatalf("PartitionDNsByDomain = (local=%v, foreign=%v, invalid=%v)", local, foreign, invalid)
	}

	gidQ := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if req.Filter != "(&(objectClass=group)(gidNumber=22100))" {
			t.Fatalf("unexpected FindGroupByGID filter: %q", req.Filter)
		}
		return []adldap.Entry{{
			DN:         "CN=hpc_users,OU=Groups,DC=example,DC=test",
			Attributes: []adldap.Attribute{{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("hpc_users")}}},
		}}, nil
	})
	grp, err := directory.FindGroupByGID(t.Context(), gidQ, "DC=example,DC=test", "22100", []string{schema.AttrSAMAccountName})
	if err != nil || grp.Text(schema.AttrSAMAccountName) != "hpc_users" {
		t.Fatalf("FindGroupByGID = (%+v, %v)", grp, err)
	}
	for _, badGID := range []string{"", "abc", "-1", "999999999999"} {
		if _, badErr := directory.FindGroupByGID(t.Context(), gidQ, "DC=example,DC=test", badGID, nil); !errors.Is(badErr, directory.ErrMalformed) {
			t.Fatalf("FindGroupByGID(%q) err = %v, want ErrMalformed", badGID, badErr)
		}
	}

	userSID, _ := secdesc.ParseSID("S-1-5-21-100-200-300-1001")
	userSIDWire, _ := secdesc.EncodeSID(userSID)
	userGUID := secdesc.GUID{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	acctQ := funcQuerier(func(_ context.Context, req adldap.SearchRequest) ([]adldap.Entry, error) {
		if !strings.Contains(req.Filter, "(sAMAccountName=alice)") {
			t.Fatalf("unexpected ResolveKerberosAccount filter: %q", req.Filter)
		}
		return []adldap.Entry{{
			DN: "CN=Alice,OU=Users,DC=example,DC=test",
			Attributes: []adldap.Attribute{
				{Name: schema.AttrSAMAccountName, Values: [][]byte{[]byte("alice")}},
				{Name: "userPrincipalName", Values: [][]byte{[]byte("alice@example.test")}},
				{Name: schema.AttrObjectSID, Values: [][]byte{userSIDWire}},
				{Name: schema.AttrObjectGUID, Values: [][]byte{userGUID.Bytes()}},
			},
		}}, nil
	})
	acct, err := directory.ResolveKerberosAccount(t.Context(), acctQ, "DC=example,DC=test", "  alice@EXAMPLE.TEST  ", "EXAMPLE.TEST")
	if err != nil || acct.Text(schema.AttrSAMAccountName) != "alice" {
		t.Fatalf("ResolveKerberosAccount = (%+v, %v)", acct, err)
	}
	for _, badPrincipal := range []string{"alice@OTHER.TEST", "alice@", "alice@a@EXAMPLE.TEST"} {
		if _, badErr := directory.ResolveKerberosAccount(t.Context(), acctQ, "DC=example,DC=test", badPrincipal, "EXAMPLE.TEST"); !errors.Is(badErr, directory.ErrMalformed) {
			t.Fatalf("ResolveKerberosAccount(%q) err = %v, want ErrMalformed", badPrincipal, badErr)
		}
	}
}
