package stracedecode

import (
	"math"
	"strconv"
	"testing"
)

func TestPacketFilterMaxInt(t *testing.T) {
	t.Parallel()

	filter, err := parsePacketFilter(strconv.Itoa(math.MaxInt) + ", 5-" + strconv.Itoa(math.MaxInt) + ", +2 , 8-12,,")
	if err != nil {
		t.Fatal(err)
	}
	if len(filter) != 2 {
		t.Fatalf("want two disjoint intervals, got %d", len(filter))
	}
	for _, value := range []int{2, 5, 12, math.MaxInt - 1, math.MaxInt} {
		if !filter.allows(value) {
			t.Errorf("packet %d excluded", value)
		}
	}
	for _, value := range []int{0, 1, 3, 4} {
		if filter.allows(value) {
			t.Errorf("packet %d included", value)
		}
	}
	if _, err := parsePacketFilter(strconv.FormatUint(uint64(math.MaxInt)+1, 10)); err == nil {
		t.Fatal("accepted packet number above MaxInt")
	}
}

func TestMismatchFilterMaxUint32(t *testing.T) {
	t.Parallel()

	filter, err := parseIgnoreCmdMismatchFilter("4294967295, 0-3, 6-4294967295, 1-2, 9-10")
	if err != nil {
		t.Fatal(err)
	}
	if len(filter) != 2 {
		t.Fatalf("want two disjoint intervals, got %d", len(filter))
	}
	for _, value := range []uint32{0, 1, 3, 6, math.MaxUint32 - 1, math.MaxUint32} {
		if !filter.contains(value) {
			t.Errorf("command %d excluded", value)
		}
	}
	for _, value := range []uint32{4, 5} {
		if filter.contains(value) {
			t.Errorf("command %d included", value)
		}
	}
	for _, invalid := range []string{"4294967296", "0-4294967296", "+1", "-1"} {
		if _, err := parseIgnoreCmdMismatchFilter(invalid); err == nil {
			t.Errorf("accepted invalid command filter %q", invalid)
		}
	}
}

func TestEmptyRangeFilterDefaults(t *testing.T) {
	t.Parallel()

	packets, err := parsePacketFilter(" , , ")
	if err != nil || !packets.allows(1) || !packets.allows(math.MaxInt) {
		t.Fatalf("empty packet filter should allow all: %v", err)
	}
	mismatches, err := parseIgnoreCmdMismatchFilter(" , , ")
	if err != nil || mismatches.contains(0) || mismatches.contains(math.MaxUint32) {
		t.Fatalf("empty mismatch filter should ignore none: %v", err)
	}
}
