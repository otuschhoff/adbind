package fileguard

import (
	"bytes"
	"math"
	"os"
	"path/filepath"
	"testing"
)

func TestReadRegularFileBounds(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bundle.pem")
	body := []byte("public trust material")
	if err := os.WriteFile(path, body, 0o644); err != nil { // #nosec G306 -- Public trust fixture, not credential material.
		t.Fatal(err)
	}
	for _, limit := range []int64{0, -1, math.MaxInt64, int64(len(body) - 1)} {
		if got, err := ReadRegularFile(path, limit); err == nil || got != nil {
			t.Fatalf("limit %d accepted invalid/oversized input: %q, %v", limit, got, err)
		}
	}
	got, err := ReadRegularFile(path, int64(len(body)))
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("exact bounded public input rejected: %q, %v", got, err)
	}
	if got, err := ReadRegularFile(dir, 1024); err == nil || got != nil {
		t.Fatalf("directory accepted as regular input: %q, %v", got, err)
	}
}
