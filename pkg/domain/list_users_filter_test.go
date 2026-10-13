package domain

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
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

	if !isEligibleListGroupRecord(base) {
		t.Fatal("isEligibleListGroupRecord(base) = false, want true")
	}

	missingGID := base
	missingGID.Attributes = cloneAttrs(base.Attributes)
	delete(missingGID.Attributes, "gidnumber")
	if isEligibleListGroupRecord(missingGID) {
		t.Fatal("missing gidNumber considered eligible, want false")
	}

	negativeGID := base
	negativeGID.Attributes = cloneAttrs(base.Attributes)
	negativeGID.Attributes["gidnumber"] = []string{"-1"}
	if isEligibleListGroupRecord(negativeGID) {
		t.Fatal("gidNumber=-1 considered eligible, want false")
	}

	nonSecurity := base
	nonSecurity.Attributes = cloneAttrs(base.Attributes)
	nonSecurity.Attributes["grouptype"] = []string{"2"}
	if isEligibleListGroupRecord(nonSecurity) {
		t.Fatal("distribution group considered eligible, want false")
	}

	unsignedSecurity := base
	unsignedSecurity.Attributes = cloneAttrs(base.Attributes)
	unsignedSecurity.Attributes["grouptype"] = []string{"2147483650"}
	if !isEligibleListGroupRecord(unsignedSecurity) {
		t.Fatal("unsigned security-enabled groupType considered ineligible, want true")
	}

	missingGroupType := base
	missingGroupType.Attributes = cloneAttrs(base.Attributes)
	delete(missingGroupType.Attributes, "grouptype")
	if !isEligibleListGroupRecord(missingGroupType) {
		t.Fatal("missing groupType considered ineligible, want true")
	}
}

func cloneAttrs(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}
