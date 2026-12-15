package domain

import (
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/ldap/v3"
)

func TestIsEligibleListUserRecord(t *testing.T) {
	base := ldapcache.ObjectRecord{
		DN: "CN=alice,DC=testdomain,DC=local",
		Attributes: map[string][]string{
			"objectclass":    {"top", "person", "user"},
			"objectcategory": {"CN=Person,CN=Schema,CN=Configuration,DC=testdomain,DC=local"},
			"samaccountname": {"alice"},
			"uidnumber":      {"1001"},
			"gidnumber":      {"0"},
			"loginshell":     {"/bin/bash"},
		},
	}

	if !isEligibleListUserRecord(base) {
		t.Fatal("isEligibleListUserRecord(base) = false, want true")
	}

	uidZero := base
	uidZero.Attributes = cloneAttrs(base.Attributes)
	uidZero.Attributes["uidnumber"] = []string{"0"}
	if !isEligibleListUserRecord(uidZero) {
		t.Fatal("uidNumber=0 considered ineligible, want true")
	}

	gidNegative := base
	gidNegative.Attributes = cloneAttrs(base.Attributes)
	gidNegative.Attributes["gidnumber"] = []string{"-1"}
	if !isEligibleListUserRecord(gidNegative) {
		t.Fatal("gidNumber=-1 considered ineligible, want true")
	}

	noShell := base
	noShell.Attributes = cloneAttrs(base.Attributes)
	noShell.Attributes["loginshell"] = []string{""}
	if !isEligibleListUserRecord(noShell) {
		t.Fatal("empty loginShell considered ineligible, want true")
	}
}

func TestIsEligibleListUserWithPOSIXRecord(t *testing.T) {
	base := ldapcache.ObjectRecord{
		DN: "CN=alice,DC=testdomain,DC=local",
		Attributes: map[string][]string{
			"objectclass":    {"top", "person", "user"},
			"objectcategory": {"CN=Person,CN=Schema,CN=Configuration,DC=testdomain,DC=local"},
			"samaccountname": {"alice"},
			"uidnumber":      {"1001"},
			"gidnumber":      {"1002"},
		},
	}

	if !isEligibleListUserWithPOSIXRecord(base) {
		t.Fatal("isEligibleListUserWithPOSIXRecord(base) = false, want true")
	}

	missingUID := base
	missingUID.Attributes = cloneAttrs(base.Attributes)
	delete(missingUID.Attributes, "uidnumber")
	if isEligibleListUserWithPOSIXRecord(missingUID) {
		t.Fatal("missing uidNumber considered eligible, want false")
	}

	missingGID := base
	missingGID.Attributes = cloneAttrs(base.Attributes)
	delete(missingGID.Attributes, "gidnumber")
	if isEligibleListUserWithPOSIXRecord(missingGID) {
		t.Fatal("missing gidNumber considered eligible, want false")
	}
}

func TestIsEligibleListGroupRecord(t *testing.T) {
	base := ldapcache.ObjectRecord{
		DN: "CN=devs,DC=testdomain,DC=local",
		Attributes: map[string][]string{
			"objectclass":    {"top", "group"},
			"samaccountname": {"devs"},
			"gidnumber":      {"1002"},
			"grouptype":      {"-2147483646"},
		},
	}

	if !isEligibleListGroupRecord(nil, base) {
		t.Fatal("isEligibleListGroupRecord(base) = false, want true")
	}

	missingGID := base
	missingGID.Attributes = cloneAttrs(base.Attributes)
	delete(missingGID.Attributes, "gidnumber")
	if isEligibleListGroupRecord(nil, missingGID) {
		t.Fatal("missing gidNumber considered eligible, want false")
	}

	negativeGID := base
	negativeGID.Attributes = cloneAttrs(base.Attributes)
	negativeGID.Attributes["gidnumber"] = []string{"-1"}
	if isEligibleListGroupRecord(nil, negativeGID) {
		t.Fatal("gidNumber=-1 considered eligible, want false")
	}

	nonSecurity := base
	nonSecurity.Attributes = cloneAttrs(base.Attributes)
	nonSecurity.Attributes["grouptype"] = []string{"2"}
	if isEligibleListGroupRecord(nil, nonSecurity) {
		t.Fatal("distribution group considered eligible, want false")
	}

	unsignedSecurity := base
	unsignedSecurity.Attributes = cloneAttrs(base.Attributes)
	unsignedSecurity.Attributes["grouptype"] = []string{"2147483650"}
	if !isEligibleListGroupRecord(nil, unsignedSecurity) {
		t.Fatal("unsigned security-enabled groupType considered ineligible, want true")
	}

	missingGroupType := base
	missingGroupType.Attributes = cloneAttrs(base.Attributes)
	delete(missingGroupType.Attributes, "grouptype")
	if !isEligibleListGroupRecord(nil, missingGroupType) {
		t.Fatal("missing groupType considered ineligible, want true")
	}
}

func TestListGroupEligibilityValidatesGroupTypeShape(t *testing.T) {
	const groupType = "groupType"
	const securityType = "2147483650"
	const distributionType = "2"
	for _, tt := range []struct {
		name  string
		attrs []*ldap.EntryAttribute
		want  bool
	}{
		{
			name: "multivalued scalar", want: false,
			attrs: []*ldap.EntryAttribute{ldap.NewEntryAttribute(groupType, []string{securityType, distributionType})},
		},
		{
			name: "repeated descriptions", want: false,
			attrs: []*ldap.EntryAttribute{
				ldap.NewEntryAttribute(groupType, []string{distributionType}),
				ldap.NewEntryAttribute(strings.ToUpper(groupType), []string{securityType}),
			},
		},
		{
			name: "ranged scalar", want: false,
			attrs: []*ldap.EntryAttribute{ldap.NewEntryAttribute(groupType+";binary;RANGE=0-*", []string{securityType})},
		},
		{
			name: "distribution scalar followed by empty description", want: false,
			attrs: []*ldap.EntryAttribute{
				ldap.NewEntryAttribute(groupType, []string{distributionType}),
				ldap.NewEntryAttribute(strings.ToUpper(groupType), nil),
			},
		},
		{
			name: "security scalar followed by empty description", want: true,
			attrs: []*ldap.EntryAttribute{
				ldap.NewEntryAttribute(groupType, []string{securityType}),
				ldap.NewEntryAttribute(strings.ToUpper(groupType), nil),
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			entry := posixEntry("devs", "group", "", "2001", "S-1-5-21-5-7-6-2001")
			entry.Attributes = append(entry.Attributes, tt.attrs...)
			var rec ldapcache.ObjectRecord
			rec.DN = entry.DN
			rec.Attributes = entryAttrsToLowerMap(entry)
			if got := isEligibleListGroupRecord(nil, rec); got != tt.want {
				t.Errorf("live group eligibility = %t, want %t", got, tt.want)
			}

			d := identityDomain(t, entry)
			cached, found, err := d.LDAPCacheState().LoadObjectRecordByDN(entry.DN)
			if err != nil || !found {
				t.Fatalf("cached group found = %t, error = %v", found, err)
			}
			if got := isEligibleListGroupRecord(nil, cached); got != tt.want {
				t.Errorf("cached group eligibility = %t, want %t", got, tt.want)
			}
		})
	}
}

func cloneAttrs(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}
