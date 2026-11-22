package librarycontract

import (
	"os"
	"testing"
)

func openFixtureRoot(t *testing.T, directory string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := root.Close(); err != nil {
			t.Errorf("close fixture root %q: %v", directory, err)
		}
	})
	return root
}
