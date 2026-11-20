package netgroup

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func TestTriplesPreserveWildcardsAndLiteralFields(t *testing.T) {
	for value, want := range map[string]Triple{
		"(,,)": {}, "(host,user,example.test)": {"host", "user", "example.test"},
		"( -, *, )": {"-", "*", ""}, "(HOST,user@domain,DOMAIN)": {"HOST", "user@domain", "DOMAIN"},
	} {
		if got, err := ParseTriple(value); err != nil || got != want {
			t.Fatal(value, got, err)
		}
	}
	for _, value := range []string{"", "()", "(,)", "(a,b,c,d)", "a,b,c", "(a,b,c)\x00", "(a,\x00,c)", "(a,é,c)", "(a,b c,d)", "(a,(b),c)", "(" + strings.Repeat("x", MaxNameBytes+1) + ",,)"} {
		if _, err := ParseTriple(value); !errors.Is(err, ldapattr.ErrInvalidMapping) {
			t.Fatal("invalid triple accepted", value, err)
		}
	}
}

func TestResolveValidatesNestingAndDeduplicatesCompleteClosures(t *testing.T) {
	wildcard, literal := Triple{}, Triple{"-", "*", "EXAMPLE"}
	definitions := []Definition{
		{Name: "root", Triples: []Triple{literal}, Members: []string{"Child", "leaf", "CHILD"}},
		{Name: "child", Triples: []Triple{wildcard}, Members: []string{"leaf"}},
		{Name: "leaf", Triples: []Triple{literal}},
		{Name: "empty"},
	}
	got, err := Resolve(definitions, "ROOT")
	if err != nil || !reflect.DeepEqual(got, []Triple{wildcard, literal}) {
		t.Fatal("invalid closure or field normalization", got, err)
	}
	if got, err := Resolve(definitions, "empty"); err != nil || len(got) != 0 {
		t.Fatal("empty group became absence", got, err)
	}
	if got, err := Resolve(definitions, "missing"); got != nil || !errors.Is(err, ErrNotFound) {
		t.Fatal("missing group became empty success", got, err)
	}
	for name, broken := range map[string][]Definition{
		"cycle":      {{Name: "root", Members: []string{"child"}}, {Name: "child", Members: []string{"root"}}},
		"missing":    {{Name: "root", Members: []string{"missing"}}},
		"duplicate":  {{Name: "root"}, {Name: "ROOT"}},
		"bad-name":   {{Name: "root@other"}},
		"bad-member": {{Name: "root", Members: []string{"bad,name"}}},
		"bad-triple": {{Name: "root", Triples: []Triple{{User: "bad\nfield"}}}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := Resolve(broken, "root"); got != nil || !errors.Is(err, ldapattr.ErrInvalidMapping) {
				t.Fatal("invalid graph returned a partial set", got, err)
			}
		})
	}
}

func TestResolveCapacityThresholds(t *testing.T) {
	for _, count := range []int{MaxDepth, MaxDepth + 1} {
		definitions := make([]Definition, count)
		for i := range definitions {
			definitions[i].Name = fmt.Sprintf("g%d", i)
			if i+1 < count {
				definitions[i].Members = []string{fmt.Sprintf("g%d", i+1)}
			}
		}
		if _, err := Resolve(definitions, "g0"); (err == nil) != (count == MaxDepth) {
			t.Fatal("wrong nesting boundary", count, err)
		}
	}
	for _, count := range []int{MaxTriples, MaxTriples + 1} {
		triples := make([]Triple, count)
		for i := range triples {
			triples[i] = Triple{Host: fmt.Sprintf("host%d", i)}
		}
		if got, err := Resolve([]Definition{{Name: "root", Triples: triples}}, "root"); (err == nil) != (count == MaxTriples) ||
			err == nil && len(got) != count {
			t.Fatal("wrong triple boundary", count, len(got), err)
		}
	}
	if _, err := Resolve(make([]Definition, MaxDefinitions+1), "root"); !errors.Is(err, ErrTooLarge) {
		t.Fatal("definition bound not enforced", err)
	}
	baseBytes := len("root") + 128
	perTriple := 3*MaxNameBytes + 64
	count := (MaxBytes - baseBytes) / perTriple
	triples := make([]Triple, count+1)
	for i := range count {
		triples[i] = Triple{strings.Repeat("x", MaxNameBytes), strings.Repeat("y", MaxNameBytes), strings.Repeat("z", MaxNameBytes)}
	}
	remainder := MaxBytes - baseBytes - count*perTriple - 64
	triples[count].Host = strings.Repeat("x", remainder)
	if _, err := Resolve([]Definition{{Name: "root", Triples: triples}}, "root"); err != nil {
		t.Fatal("exact byte capacity rejected", err)
	}
	triples[count].Host += "x"
	if _, err := Resolve([]Definition{{Name: "root", Triples: triples}}, "root"); !errors.Is(err, ErrTooLarge) {
		t.Fatal("one byte beyond capacity accepted", err)
	}
}

func TestNetgroupBaseIsExplicitAndDomainBound(t *testing.T) {
	for base, valid := range map[string]bool{
		"OU=Netgroups,DC=example,DC=test": true, "DC=example,DC=test": true,
		"": false, "OU=Netgroups,DC=foreign,DC=test": false, "broken": false,
		"OU=Netgroups,DC=child,DC=example,DC=test":  false,
		"OU=Netgroups,DC=example,DC=test\n":         false,
		"OU=Netgroups\\, Unix,DC=EXAMPLE,dc=TEST":   true,
		"CN=Container,OU=Groups,DC=example,DC=test": true,
		"OU=Netgroups+DC=child,DC=example,DC=test":  false,
	} {
		if err := ValidateBase(base, "example.test"); (err == nil) != valid {
			t.Fatal(base, err)
		}
	}
	if err := ValidateBase("OU=Netgroups,DC=child,DC=example,DC=test", "CHILD.example.test."); err != nil {
		t.Fatal("explicitly configured child-domain authority rejected", err)
	}
	if err := ValidateBase("OU=Netgroups,DC=example,DC=test", "child.example.test"); err == nil {
		t.Fatal("child domain accepted its parent's source")
	}
}

func FuzzNetgroupTriple(f *testing.F) {
	for _, seed := range []string{"(,,)", "(host,user,domain)", "( -, *, )", "(a,b,c,d)", "(\x00,,)"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		triple, err := ParseTriple(value)
		if err == nil {
			if _, err := Resolve([]Definition{{Name: "root", Triples: []Triple{triple}}}, "root"); err != nil {
				t.Fatal("parser and semantic validation disagree", err)
			}
		}
	})
}
