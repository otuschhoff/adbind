package directory_test

import (
	"errors"
	"math"
	"testing"

	"github.com/otuschhoff/adbind/ad/directory"
)

func TestAllocatePOSIXID(t *testing.T) {
	t.Parallel()
	used := map[int]string{5000: "alice", 5001: "bob"}

	if got, owner, err := directory.AllocatePOSIXID("5000", 0, 5000, "alice", used); err != nil || owner != "" || got != "5000" {
		t.Fatalf("preserve current = (%q, %q, %v)", got, owner, err)
	}
	if got, owner, err := directory.AllocatePOSIXID("", 0, 5000, "carol", used); err != nil || owner != "" || got != "5002" {
		t.Fatalf("next free = (%q, %q, %v)", got, owner, err)
	}
	if got, owner, err := directory.AllocatePOSIXID("", 5000, 5000, "ALICE", used); err != nil || owner != "" || got != "5000" {
		t.Fatalf("same owner = (%q, %q, %v)", got, owner, err)
	}
	if _, owner, err := directory.AllocatePOSIXID("", 5001, 5000, "alice", used); !errors.Is(err, directory.ErrPOSIXIDTaken) || owner != "bob" {
		t.Fatalf("conflict = (%q, %v), want bob + ErrPOSIXIDTaken", owner, err)
	}
	if _, _, err := directory.AllocatePOSIXID("", -1, 5000, "alice", used); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("negative requested err = %v, want ErrMalformed", err)
	}
	if _, _, err := directory.AllocatePOSIXID("", 0, -5, "alice", used); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("negative minID err = %v, want ErrMalformed", err)
	}
	if _, _, err := directory.AllocatePOSIXID("", 0, math.MaxInt32, "alice", map[int]string{math.MaxInt32: "bob"}); !errors.Is(err, directory.ErrMalformed) {
		t.Fatalf("exhausted range err = %v, want ErrMalformed", err)
	}
}
