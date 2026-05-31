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
	if isEligibleListUserRecord(uidZero) {
		t.Fatal("uidNumber=0 considered eligible, want false")
	}

	gidNegative := base
	gidNegative.Attributes = cloneAttrs(base.Attributes)
	gidNegative.Attributes["gidnumber"] = []string{"-1"}
	if isEligibleListUserRecord(gidNegative) {
		t.Fatal("gidNumber=-1 considered eligible, want false")
	}

	noShell := base
	noShell.Attributes = cloneAttrs(base.Attributes)
	noShell.Attributes["loginshell"] = []string{""}
	if isEligibleListUserRecord(noShell) {
		t.Fatal("empty loginShell considered eligible, want false")
	}
}

func cloneAttrs(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}
