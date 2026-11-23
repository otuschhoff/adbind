package sudorules

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

func rule(name string, users ...string) Rule {
	return Rule{Name: name, Attributes: []Attribute{{Name: "sudoUser", Values: users}, {Name: "sudoHost", Values: []string{"ALL", "!untrusted"}}, {Name: "sudoCommand", Values: []string{"/usr/bin/id", "!/usr/bin/id --unsafe"}}}}
}

func TestSudoProjectionDetachesPreservesPolicyAndOrdersRules(t *testing.T) {
	a, b := rule("a", "alice", "!bob"), rule("b", "%ops", "+netgroup")
	a.Attributes = append(a.Attributes, Attribute{Name: "SUDOORDER", Values: []string{"42"}}, Attribute{Name: "sudoOption", Values: []string{"!authenticate", "env_keep+=EXAMPLE"}})
	b.Attributes = append(b.Attributes, Attribute{Name: "sudoOrder", Values: []string{"1"}})
	records, err := Validate([]Rule{b, a})
	if err != nil || len(records) != 2 {
		t.Fatal(records, err)
	}
	if records[0].Name != "a" || !reflect.DeepEqual(records[0].Values("cn"), []string{"a"}) ||
		!reflect.DeepEqual(records[0].Values("sudoOrder"), []string{"42"}) {
		t.Fatal(records, err)
	}
	a.Attributes[0].Values[0] = "changed"
	if !reflect.DeepEqual(records[0].Values("sudoUser"), []string{"alice", "!bob"}) ||
		!reflect.DeepEqual(records[0].Values("sudoCommand"), []string{"/usr/bin/id", "!/usr/bin/id --unsafe"}) {
		t.Fatal("policy reordered or source memory retained", records)
	}
	for _, record := range records {
		if record.AccountedBytes() <= 0 {
			t.Fatal("missing budget")
		}
	}
}

func TestSudoCandidateSelectionIsNotAuthorization(t *testing.T) {
	input := []Rule{
		rule("literal", "alice"), rule("other", "bob"), rule("numeric", "#1001"), rule("all", "ALL"),
		rule("group", "%ops"), rule("nongroup", "%:external"), rule("gid", "%#2001"), rule("netgroup", "+ops"),
		rule("wildcard", "a*"), rule("negative", "!bob"),
		{Name: "defaults", Attributes: []Attribute{{Name: "sudoOption", Values: []string{"authenticate"}}}},
	}
	records, err := Validate(input)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	got := Candidates(records, []string{"alice", "alice@example.test", "EXAMPLE\\alice"}, 1001, false, now)
	if len(got) != 9 {
		t.Fatal("candidate filtering guessed group/netgroup/negation or included another literal", got)
	}
	defaults := Candidates(records, []string{"alice"}, 1001, true, now)
	if len(defaults) != 1 || defaults[0].Name != "defaults" {
		t.Fatal(defaults)
	}
}

func TestSudoGeneralizedTimeBoundsAndActivity(t *testing.T) {
	record := rule("timed", "ALL")
	record.Attributes = append(record.Attributes,
		Attribute{Name: "sudoNotBefore", Values: []string{"20260102040505+0100", "20260102030405.0Z", "20260102030406,0Z"}},
		Attribute{Name: "sudoNotAfter", Values: []string{"20260102030408Z", "20260102030409Z"}})
	valid, err := Validate([]Rule{record})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(valid[0].Values("sudoNotBefore"), []string{"20260102030405Z"}) || !reflect.DeepEqual(valid[0].Values("sudoNotAfter"), []string{"20260102030409Z"}) {
		t.Fatal("time aggregation changed upstream earliest/latest semantics", valid)
	}
	for second := 4; second <= 10; second++ {
		got := Candidates(valid, nil, 1001, false, time.Date(2026, 1, 2, 3, 4, second, 0, time.UTC))
		if (len(got) == 1) != (second >= 5 && second <= 9) {
			t.Fatal("inclusive time bounds", second, got)
		}
	}
	for _, text := range []string{"2026010203Z", "202601020304Z", "20260102030405Z", "20260102030405,0-0130"} {
		if _, err := parseTime(text); err != nil {
			t.Fatal(text, err)
		}
	}
	for _, text := range []string{"20260230030405Z", "20260102030405", "20260102030405.5Z", "20260102030405+2500", "20260102030405+0160", "00000102030405Z", "99991231235959-2300", "20260102030405Ztail"} {
		if _, err := parseTime(text); err == nil {
			t.Fatal("unsupported/malformed time accepted", text)
		}
	}
}

func TestSudoCorruptionRejectsWholeProjection(t *testing.T) {
	for _, mode := range []string{
		"name", "duplicate", "unicode-fold", "unknown", "duplicate-attribute", "empty-attribute", "empty-value", "control",
		"cn", "missing-user", "missing-host", "missing-command", "bad-order", "multi-order", "bad-time", "reversed-time", "default-scope", "default-runas", "default-empty",
	} {
		t.Run(mode, func(t *testing.T) {
			item := rule("a", "alice")
			records := []Rule{item}
			switch mode {
			case "name":
				records[0].Name = ""
			case "duplicate":
				records = append(records, rule("A", "bob"))
			case "unicode-fold":
				records = []Rule{rule("s", "alice"), rule("\u017f", "bob")}
			case "unknown":
				records[0].Attributes = append(records[0].Attributes, Attribute{Name: "unicodePwd", Values: []string{"private"}})
			case "duplicate-attribute":
				records[0].Attributes = append(records[0].Attributes, item.Attributes[0])
			case "empty-attribute":
				records[0].Attributes[0].Values = nil
			case "empty-value":
				records[0].Attributes[0].Values = []string{""}
			case "control":
				records[0].Attributes[0].Values = []string{"alice\nALL"}
			case "cn":
				records[0].Attributes = append(records[0].Attributes, Attribute{Name: "cn", Values: []string{"b"}})
			case "missing-user":
				records[0].Attributes = records[0].Attributes[1:]
			case "missing-host":
				records[0].Attributes = append(records[0].Attributes[:1], records[0].Attributes[2])
			case "missing-command":
				records[0].Attributes = records[0].Attributes[:2]
			case "bad-order":
				records[0].Attributes = append(records[0].Attributes, Attribute{Name: "sudoOrder", Values: []string{"1.5"}})
			case "multi-order":
				records[0].Attributes = append(records[0].Attributes, Attribute{Name: "sudoOrder", Values: []string{"1", "2"}})
			case "bad-time":
				records[0].Attributes = append(records[0].Attributes, Attribute{Name: "sudoNotAfter", Values: []string{"invalid"}})
			case "reversed-time":
				records[0].Attributes = append(records[0].Attributes, Attribute{Name: "sudoNotBefore", Values: []string{"20260101000000Z"}}, Attribute{Name: "sudoNotAfter", Values: []string{"20250101000000Z"}})
			case "default-scope":
				records[0].Name = "defaults"
			case "default-runas":
				records = []Rule{{Name: "defaults", Attributes: []Attribute{{Name: "sudoOption", Values: []string{"authenticate"}}, {Name: "sudoRunAsUser", Values: []string{"root"}}}}}
			case "default-empty":
				records = []Rule{{Name: "defaults"}}
			}
			if valid, err := Validate(records); valid != nil || !errors.Is(err, ErrInvalid) {
				t.Fatal(mode, valid, err)
			}
		})
	}
}

func TestSudoExactProjectionBounds(t *testing.T) {
	for _, count := range []int{MaxRecords, MaxRecords + 1} {
		records := make([]Rule, count)
		for i := range records {
			records[i] = rule(fmt.Sprintf("r%d", i), "ALL")
		}
		// A full policy may hit the byte cap before the object cap.
		if _, err := Validate(records); !errors.Is(err, ErrTooLarge) {
			t.Fatal(count, err)
		}
	}
	for _, count := range []int{MaxValues, MaxValues + 1} {
		item := rule("a", "ALL")
		values := make([]string, count)
		for i := range values {
			values[i] = fmt.Sprintf("/bin/cmd%d", i)
		}
		item.Attributes[2].Values = values
		_, err := Validate([]Rule{item})
		if (err == nil) != (count == MaxValues) {
			t.Fatal(count, err)
		}
	}
	for _, n := range []int{MaxValue, MaxValue + 1} {
		item := rule("a", "ALL")
		item.Attributes[2].Values = []string{strings.Repeat("x", n)}
		_, err := Validate([]Rule{item})
		if (err == nil) != (n == MaxValue) {
			t.Fatal(n, err)
		}
	}
}

func TestSudoExactProjectionByteLimit(t *testing.T) {
	item := rule("a", "ALL")
	for i := range 31 {
		item.Attributes[2].Values = append(item.Attributes[2].Values, fmt.Sprintf("%06d", i)+strings.Repeat("x", MaxValue-6))
	}
	valid, err := Validate([]Rule{item})
	if err != nil {
		t.Fatal(err)
	}
	padding := MaxBytes - valid[0].AccountedBytes() - valueOverhead
	if padding < 1 || padding >= MaxValue {
		t.Fatal("fixture does not isolate aggregate projection boundary", padding)
	}
	item.Attributes[2].Values = append(item.Attributes[2].Values, strings.Repeat("z", padding))
	valid, err = Validate([]Rule{item})
	if err != nil || len(valid) != 1 || valid[0].AccountedBytes() != MaxBytes {
		t.Fatal("exact projection limit rejected", err)
	}
	item.Attributes[2].Values[len(item.Attributes[2].Values)-1] += "z"
	if _, err := Validate([]Rule{item}); !errors.Is(err, ErrTooLarge) {
		t.Fatal("one-byte projection overflow accepted", err)
	}
	if _, err := Validate(make([]Rule, MaxRecords+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal("object cap not independently enforced", err)
	}
}

func FuzzSudoRuleValues(f *testing.F) {
	f.Add("alice", "/bin/id", "20260101000000Z")
	f.Add("+ops", "ALL", "bad")
	f.Fuzz(func(t *testing.T, user, command, stamp string) {
		item := rule("a", user)
		item.Attributes[2].Values = []string{command}
		item.Attributes = append(item.Attributes, Attribute{Name: "sudoNotBefore", Values: []string{stamp}})
		valid, err := Validate([]Rule{item})
		if err == nil {
			if len(valid) != 1 || valid[0].Name != "a" {
				t.Fatal("invalid detached result")
			}
			Candidates(valid, []string{"alice"}, 1001, false, time.Now())
		}
	})
}
