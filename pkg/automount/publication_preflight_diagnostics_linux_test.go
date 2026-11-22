package automount

import (
	"strings"
	"testing"
)

func TestParseFstabKeepsPartialInventoryOnScannerFailure(t *testing.T) {
	t.Parallel()

	input := "server:/export /existing nfs defaults 0 0\n#" + strings.Repeat("x", MaxValueBytes)
	records, err := parseFstab(t.Context(), []byte(input))
	if err == nil || !strings.Contains(err.Error(), "read filesystem table") {
		t.Fatalf("expected contextual scanner failure, got %v", err)
	}
	if len(records) != 1 || records[0].target != "/existing" {
		t.Fatalf("expected the completed record before scanner failure, got %#v", records)
	}
}
