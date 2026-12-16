package keytabutil

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestPrincipalCompatibility(t *testing.T) {
	kt := keytab.New()
	if err := kt.AddEntry("WEBHOST$", "EXAMPLE.TEST", []byte("synthetic-fixture-only"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	defer clear(kt.Entries[0].Key.KeyValue)
	metadata := Metadata(kt)
	if len(metadata) != 1 || metadata[0].KeyLength != 32 {
		t.Fatal("invalid metadata projection", metadata)
	}
	got, err := SelectPrincipal(metadata, "", "webhost.example.test", "example.test")
	if err != nil || got.Principal != "WEBHOST$@EXAMPLE.TEST" {
		t.Fatal("unexpected principal selection", got, err)
	}
	components, err := ParsePrincipal("host/webhost@EXAMPLE.TEST", "example.test")
	if err != nil || !reflect.DeepEqual(components, []string{"host", "webhost"}) {
		t.Fatal("principal parser bridge differs", components, err)
	}
	if !Matches("EXAMPLE.TEST", components, "example.test", []string{"HOST", "WEBHOST"}) {
		t.Fatal("principal match bridge differs")
	}
	metadata[0].Components[0] = "OTHER$"
	if kt.Entries[0].Principal.Components[0] != "WEBHOST$" || Metadata(nil) != nil {
		t.Fatal("metadata aliases keytab")
	}
	if got := MachineEntryIndexes(kt, "example.test", "webhost$"); !reflect.DeepEqual(got, []int{0}) {
		t.Fatal("machine index prior art changed", got)
	}
}

func TestPrincipalErrorContext(t *testing.T) {
	t.Parallel()

	_, parseErr := ParsePrincipal("host/webhost@OTHER.TEST", "EXAMPLE.TEST")
	if parseErr == nil || !strings.HasPrefix(parseErr.Error(), "parse keytab principal: ") || errors.Unwrap(parseErr) == nil {
		t.Fatalf("expected a wrapped parse error, got %v", parseErr)
	}
	_, selectErr := SelectPrincipal(nil, "", "webhost", "EXAMPLE.TEST")
	if selectErr == nil || !strings.HasPrefix(selectErr.Error(), "select keytab principal: ") || errors.Unwrap(selectErr) == nil {
		t.Fatalf("expected a wrapped selection error, got %v", selectErr)
	}
}

func TestPrivateFileContract(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission fixture")
	}
	dir := openKeytabFixtureRoot(t)
	path := filepath.Join(dir.Name(), "private")
	if err := dir.WriteFile("private", []byte("private fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{15, 100} {
		body, err := netutil.ReadPrivateFile(path, limit)
		if err != nil || string(body) != "private fixture" {
			t.Fatalf("private read at limit %d failed: %v", limit, err)
		}
	}
	for _, limit := range []int64{0, 1, math.MaxInt64} {
		body, err := netutil.ReadPrivateFile(path, limit)
		if body != nil || err == nil || !strings.HasPrefix(err.Error(), "read private input: ") {
			t.Fatalf("private read at limit %d must return no bytes and a contextual error: %v", limit, err)
		}
	}
	if _, err := netutil.ReadPrivateFile(filepath.Join(dir.Name(), "missing"), 100); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("private read of missing file = %v; want os.ErrNotExist", err)
	}
	file, err := netutil.OpenPrivateInput(path)
	if err != nil {
		t.Fatal("private open failed", err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if err := dir.Chmod("private", 0o644); err != nil {
		t.Fatal(err)
	}
	if file, err := netutil.OpenPrivateInput(path); err == nil {
		if closeErr := file.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		t.Fatal("private open accepted public input")
	} else if !strings.HasPrefix(err.Error(), "open private input: ") {
		t.Fatalf("private open returned an error without context: %v", err)
	}
}
