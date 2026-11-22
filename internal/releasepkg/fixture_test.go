package releasepkg

import (
	"os"
	"testing"
)

func openReleaseFixtureRoot(t *testing.T, directory string) *os.Root {
	t.Helper()
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closePackageFixture(t, root) })
	return root
}
