package automountmap

import (
	"errors"
	"strings"
	"testing"
)

func TestDetachedCanonicalMapsAndRawSunRecords(t *testing.T) {
	entries := []Entry{{"z", `-fstype=nfs4 server:/export/&`}, {"A", `server:/export/"space here"`}, {"*", "server:/home/&"}}
	original := []Map{{"auto.Home", entries}, {"auto.empty", nil}}
	got, err := Validate(original)
	if err != nil || got[1].Name != "auto.empty" || got[0].Entries[0].Key != "*" {
		t.Fatal(got, err)
	}
	entries[0].Information = "changed"
	if got[0].Entries[2].Information == "changed" {
		t.Fatal("projection aliases provider")
	}
	for _, value := range []string{`-fstype=nfs server:/x`, `auto.home -timeout=60`, `server:/a server2:/b`, `:/dev/device`, `-fstype=autofs ldap:map`} {
		if err := ValidateInformation(value); err != nil {
			t.Fatal("valid raw Sun text rejected", value, err)
		}
	}
}

func TestInvalidAndExactAutomountBounds(t *testing.T) {
	for _, maps := range [][]Map{
		{{Name: ""}},
		{{Name: "auto/map"}},
		{{Name: "a"}, {Name: "a"}},
		{{Name: "a", Entries: []Entry{{"x", "server:/a"}, {"x", "server:/b"}}}},
		{{Name: "a", Entries: []Entry{{"x\x00", "server:/a"}}}},
	} {
		if _, err := Validate(maps); !errors.Is(err, ErrInvalid) {
			t.Fatal(maps, err)
		}
	}
	for _, value := range []string{"", "\x00", "server:/x\ninjected", "server:/x\\", `"unclosed`, "#comment", "\xff"} {
		if err := ValidateInformation(value); !errors.Is(err, ErrInvalid) {
			t.Fatal(value, err)
		}
	}
	if err := ValidateInformation(strings.Repeat("x", MaxValue)); err != nil {
		t.Fatal("exact value bound", err)
	}
	if err := ValidateInformation(strings.Repeat("x", MaxValue+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatal("overlong value", err)
	}
	for _, count := range []int{MaxObjects - 1, MaxObjects} {
		maps := []Map{{Name: "auto.master", Entries: make([]Entry, count)}}
		for i := range maps[0].Entries {
			maps[0].Entries[i] = Entry{"/-", "auto.direct"}
		}
		_, err := Validate(maps)
		if (err == nil) != (count == MaxObjects-1) {
			t.Fatal("objects include maps", count, err)
		}
	}
	maps := []Map{{Name: "a", Entries: []Entry{{"x", strings.Repeat("a", MaxValue)}}}}
	for len(maps[0].Entries) < 8 {
		maps[0].Entries = append(maps[0].Entries, Entry{Key: strings.Repeat("k", len(maps[0].Entries)+1), Information: strings.Repeat("v", MaxValue)})
	}
	if _, err := Validate(maps); !errors.Is(err, ErrTooLarge) {
		t.Fatal("accounted byte threshold", err)
	}
}

func FuzzInformation(f *testing.F) {
	for _, seed := range []string{"server:/home/&", `-fstype=nfs server:/"hello world"`, `"bad`, "\x00"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		err := ValidateInformation(value)
		if err == nil && !ValidText(value, MaxValue, true) {
			t.Fatal("accepted invalid text")
		}
	})
}
