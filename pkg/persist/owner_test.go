package persist

import (
	"errors"
	"testing"

	bolterrors "go.etcd.io/bbolt/errors"
)

func TestOwnerIsolatesAndRetiresStores(t *testing.T) {
	t.Parallel()
	var first, second Owner
	firstDir, secondDir, replacementDir := t.TempDir(), t.TempDir(), t.TempDir()
	for _, owner := range []*Owner{&first, &second} {
		t.Cleanup(func() {
			if err := owner.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	old, err := first.Open(firstDir)
	if err != nil {
		t.Fatal(err)
	}
	other, err := second.Open(secondDir)
	if err != nil {
		t.Fatal(err)
	}
	if got, reopenErr := first.Open(replacementDir); reopenErr != nil || got != old {
		t.Fatalf("repeated Open() = %p, %v; want %p", got, reopenErr, old)
	}
	if closeErr := first.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if first.Active() != nil || second.Active() != other {
		t.Fatal("retiring one owner changed another")
	}
	next, err := first.Open(replacementDir)
	if err != nil || next == old {
		t.Fatalf("replacement Open() = %p, %v", next, err)
	}
	if err := old.SetCBOR("retired", true); !errors.Is(err, bolterrors.ErrDatabaseNotOpen) {
		t.Fatalf("retired store write: %v", err)
	}
	if err := other.SetCBOR("retained", true); err != nil {
		t.Fatalf("unrelated owner lost its store: %v", err)
	}
}
