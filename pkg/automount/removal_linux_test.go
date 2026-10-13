//go:build linux

package automount

import (
	"fmt"
	"testing"
)

func TestRemovalEvidenceAllowsBothUnitsAtMountPairLimit(t *testing.T) {
	r := fixtureReader(t, fixtureSession(0), "")
	identifiers := make([]string, 0, maxRemovalIdentifiers)
	for index := 0; index < MaxMountPairs; index++ {
		identifiers = append(identifiers, fmt.Sprintf("srv-%d.mount", index), fmt.Sprintf("srv-%d.automount", index))
	}
	for _, want := range []bool{false, true} {
		snapshot, err := r.Read(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if confirmed, err := r.ConfirmRemovals(snapshot, identifiers, true); confirmed != want || err != nil {
			t.Fatal("both unit identifiers per allowed mount pair exceeded evidence budget", err)
		}
	}
	snapshot, err := r.Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.ConfirmRemovals(nil, identifiers, true); err == nil {
		t.Fatal("nil snapshot accepted")
	}
	if _, err := r.ConfirmRemovals(snapshot, identifiers, true); err == nil {
		t.Fatal("confirmation failure left pre-error snapshot eligible")
	}
}
