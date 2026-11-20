package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type TraceIO struct {
	Operation string
	Data      []byte
}

func WriteSyntheticStrace(t testing.TB, records ...TraceIO) string {
	t.Helper()
	var trace strings.Builder
	for _, record := range records {
		if record.Operation != "read" && record.Operation != "write" {
			t.Fatalf("invalid synthetic trace operation %q", record.Operation)
		}
		fmt.Fprintf(&trace, "%s(3, \"", record.Operation)
		for _, value := range record.Data {
			fmt.Fprintf(&trace, "\\%03o", value)
		}
		fmt.Fprintf(&trace, "\", %d) = %d\n", len(record.Data), len(record.Data))
	}
	path := filepath.Join(t.TempDir(), "synthetic.strace")
	if err := os.WriteFile(path, []byte(trace.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
