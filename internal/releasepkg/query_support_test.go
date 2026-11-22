package releasepkg

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestQuerySupportCanonicalSanitizedAndComplete(t *testing.T) {
	source := filepath.Join("..", "..")
	body, err := QuerySupport(source)
	if err != nil {
		t.Fatal(err)
	}
	if verifyErr := VerifyQuerySupport(source); verifyErr != nil {
		t.Fatal(verifyErr)
	}
	again, err := QuerySupport(source)
	if err != nil || !bytes.Equal(body, again) {
		t.Fatal("query support generation is not deterministic", err)
	}
	for _, forbidden := range []string{"/home/", "evidence_directory", "results_directory", "-----BEGIN", "package_archives", "\"calls\""} {
		if bytes.Contains(body, []byte(forbidden)) {
			t.Fatal("local paths, raw captures or unsafe material escaped projection", forbidden)
		}
	}
	var support querySupport
	if err := json.Unmarshal(body, &support); err != nil {
		t.Fatal(err)
	}
	nslcd, userdb, i386 := 0, 0, 0
	for _, tuple := range support.Tuples {
		if tuple.NSLCD.Available {
			nslcd++
		}
		if tuple.UserDB.Available {
			userdb++
		}
		if tuple.ClientABI == "i386" {
			i386++
		}
	}
	if len(support.Tuples) != 8 || nslcd != 5 || userdb != 6 || i386 != 1 {
		t.Fatal("published support coverage changed without qualification", len(support.Tuples), nslcd, userdb, i386)
	}
}

func TestQuerySupportRejectsOverclaimDriftAndNoncanonicalData(t *testing.T) {
	body, err := QuerySupport(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*querySupport){
		func(s *querySupport) { s.Schema++ },
		func(s *querySupport) { s.Status = "live-certified" },
		func(s *querySupport) { s.BootedHostQualified = true },
		func(s *querySupport) { s.LiveADQualified = true },
		func(s *querySupport) { s.Server = "linux/arm64" },
		func(s *querySupport) { s.QueryOnly = false },
		func(s *querySupport) { s.NSCD = "qualified" },
		func(s *querySupport) { s.Tuples = s.Tuples[:7] },
		func(s *querySupport) { s.Tuples[1] = s.Tuples[0] },
		func(s *querySupport) { s.Tuples[0].SSSD = "any-version" },
		func(s *querySupport) { s.Tuples[0].NSSErrorMode = "assumed-safe-fallback" },
		func(s *querySupport) { s.Tuples[0].Distro = "-----BEGIN PRIVATE KEY-----" },
		func(s *querySupport) { s.Tuples[0].ReferenceSHA256 = "not-a-digest" },
		func(s *querySupport) { s.Limits["sssd_max_packet_bytes"]++ },
		func(s *querySupport) { s.Tuples[0].UserDB.Available = !s.Tuples[0].UserDB.Available },
	} {
		var support querySupport
		if err := json.Unmarshal(body, &support); err != nil {
			t.Fatal(err)
		}
		mutate(&support)
		invalid, err := json.MarshalIndent(support, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if validateQuerySupport(append(invalid, '\n')) == nil {
			t.Fatal("invalid support claim accepted", string(invalid[:min(160, len(invalid))]))
		}
	}
	for _, invalid := range [][]byte{append(bytes.Clone(body), body...), bytes.TrimSpace(body), []byte(`{"unknown":true}`)} {
		if validateQuerySupport(invalid) == nil {
			t.Fatal("unknown/trailing/noncanonical support accepted")
		}
	}
}

func TestQuerySupportSourceAndPublishedDigestFailures(t *testing.T) {
	root := t.TempDir()
	fixture, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := fixture.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	source, err := os.OpenRoot(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := source.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if err := fixture.MkdirAll(queryReferenceRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	names := []string{"catalog.json", "nslcd_clients.json", "userdb_clients.json"}
	for _, profile := range protocol.NativeWinbindProfiles() {
		names = append(names, profile.ID()+".json")
	}
	for _, name := range names {
		reference := filepath.Join(queryReferenceRoot, name)
		body, readErr := source.ReadFile(reference)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if writeErr := fixture.WriteFile(reference, body, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	body, queryErr := QuerySupport(root)
	if queryErr != nil {
		t.Fatal(queryErr)
	}
	if verifyMissingErr := VerifyQuerySupport(root); verifyMissingErr == nil {
		t.Fatal("missing published support accepted")
	}
	if writePublishedErr := fixture.WriteFile(QuerySupportFile, body, 0o600); writePublishedErr != nil {
		t.Fatal(writePublishedErr)
	}
	if verifyPublishedErr := VerifyQuerySupport(root); verifyPublishedErr != nil {
		t.Fatal(verifyPublishedErr)
	}
	if writeStaleErr := fixture.WriteFile(QuerySupportFile, append(bytes.Clone(body), ' '), 0o600); writeStaleErr != nil {
		t.Fatal(writeStaleErr)
	}
	if verifyStaleErr := VerifyQuerySupport(root); verifyStaleErr == nil {
		t.Fatal("stale published support accepted")
	}
	reference := filepath.Join(queryReferenceRoot, "debian12-amd64.json")
	data, readReferenceErr := fixture.ReadFile(reference)
	if readReferenceErr != nil {
		t.Fatal(readReferenceErr)
	}
	if writeReferenceErr := fixture.WriteFile(reference, append(data, '\n'), 0o600); writeReferenceErr != nil {
		t.Fatal(writeReferenceErr)
	}
	if _, modifiedQueryErr := QuerySupport(root); modifiedQueryErr == nil || !strings.Contains(modifiedQueryErr.Error(), "digest mismatch") {
		t.Fatal("modified original reference accepted", modifiedQueryErr)
	}
}
