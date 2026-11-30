package releasepkg

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestDeliveryFileContract(t *testing.T) {
	want := []string{
		"adbind", "adctl", "sbom.cdx.json", "adbind-v1.2.3-windows-amd64.zip",
		"adbind-v1.2.3-linux-amd64.zip", "adbind-v1.2.3-linux-arm64.zip", "SHA256SUMS",
	}
	got, err := DeliveryFiles("v1.2.3", "")
	if err != nil || !slices.Equal(got, want) {
		t.Fatal("incorrect complete publication/attestation set", got, err)
	}
	union := make(map[string]bool)
	for _, target := range deliveryTargets() {
		got, err := DeliveryFiles("v1.2.3", target)
		expected := []string{"adbind-v1.2.3-" + target + ".zip", "SHA256SUMS"}
		if target == "linux-amd64" {
			expected = append([]string{"adbind", "adctl", "sbom.cdx.json"}, expected...)
		}
		if err != nil || !slices.Equal(got, expected) {
			t.Fatal("incorrect upload group", target, got, err)
		}
		for _, name := range got {
			union[name] = true
		}
	}
	if len(union) != len(want) {
		t.Fatal("uploads and attestation disagree")
	}
	for _, name := range want {
		if !union[name] {
			t.Fatal("upload union omits", name)
		}
	}
	for _, test := range [][2]string{{"../escape", ""}, {"v1.2.3", "linux-386"}} {
		if _, err := DeliveryFiles(test[0], test[1]); err == nil {
			t.Fatal("invalid delivery selector accepted", test)
		}
	}
}

func TestEveryMissingOrInvalidDeliveryFileRefused(t *testing.T) {
	names, namesErr := DeliveryFiles("v1.2.3", "")
	if namesErr != nil {
		t.Fatal(namesErr)
	}
	for _, name := range names {
		for _, fault := range []string{"missing", "empty", "directory", "oversize", "symlink"} {
			t.Run(name+"/"+fault, func(t *testing.T) {
				dir := t.TempDir()
				root := openReleaseFixtureRoot(t, dir)
				for _, other := range names {
					if other != name {
						if writeErr := root.WriteFile(other, []byte("nonempty fixture"), 0o600); writeErr != nil {
							t.Fatal(writeErr)
						}
					}
				}
				var testErr error
				switch fault {
				case "empty":
					testErr = root.WriteFile(name, nil, 0o600)
				case "directory":
					testErr = root.Mkdir(name, 0o700)
				case "oversize":
					var file *os.File
					file, testErr = root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
					if testErr == nil {
						testErr = errors.Join(file.Truncate(inputLimit(name)+1), file.Close())
					}
				case "symlink":
					testErr = root.Symlink(names[(slices.Index(names, name)+1)%len(names)], name)
					if testErr != nil {
						t.Skipf("symlink unavailable: %v", testErr)
					}
				}
				if testErr != nil {
					t.Fatal(testErr)
				}
				if verifyErr := VerifyDelivery(nil, filepath.Join("..", ".."), dir, "v1.2.3"); verifyErr == nil ||
					!strings.Contains(verifyErr.Error(), name) {
					t.Fatal("did not identify individually invalid delivery file", name, verifyErr)
				}
			})
		}
	}
}

func archiveFixture(t *testing.T, target string) (map[string][]byte, map[string][]byte) {
	t.Helper()
	files := fixtureFiles()
	if target != "windows-amd64" {
		files = linuxFixtureFiles()
	}
	operator := make(map[string][]byte)
	for name, body := range files {
		if name != "adbind" && name != "adctl" && name != "adbind.exe" && name != "adctl.exe" &&
			!strings.HasPrefix(name, "sbom.") {
			operator[name] = body
		}
	}
	for _, command := range []string{"adbind", "adctl"} {
		name := command
		if target == "windows-amd64" {
			name += ".exe"
		}
		files[name] = []byte("synthetic executable " + name)
		body := []byte(fmt.Sprintf(`{"bomFormat":"CycloneDX","metadata":{"component":{"version":"v1.2.3"},"properties":[{"name":"cdx:gomod:binary:hash:SHA-256","value":"%x"},{"name":"cdx:gomod:binary:name","value":"%s"}]}}`, sha256.Sum256(files[name]), name))
		var err error
		files["sbom."+command+".cdx.json"], err = canonicalSBOM(body)
		if err != nil {
			t.Fatal(err)
		}
	}
	return files, operator
}

func TestDeliveryArchiveContracts(t *testing.T) {
	for _, target := range deliveryTargets() {
		t.Run(target, func(t *testing.T) {
			files, operator := archiveFixture(t, target)
			build := func() []byte {
				t.Helper()
				body, err := archivePayload(files, "v1.2.3", target, archiveNames(target))
				if err != nil {
					t.Fatal(err)
				}
				return body
			}
			// Structural fixtures are deliberately not production executables.
			// The separate production-fixture test exercises real PE/ELF validation.
			verify := func(body []byte, name, version string) error {
				if string(body) != "synthetic executable "+name || version != "v1.2.3" {
					return errors.New("wrong synthetic executable")
				}
				return nil
			}
			first := build()
			if err := validateArchive(first, "v1.2.3", target, operator, verify); err != nil {
				t.Fatal("valid canonical archive refused", err)
			}
			if err := validateArchive(first, "v1.2.4", target, operator, verify); err == nil {
				t.Fatal("wrong version accepted")
			}
			other := "linux-amd64"
			if target == other {
				other = "linux-arm64"
			}
			if err := validateArchive(first, "v1.2.3", other, operator, verify); err == nil {
				t.Fatal("wrong target accepted")
			}
			cause := errors.New("executable verification failed")
			if err := validateArchive(first, "v1.2.3", target, operator, func([]byte, string, string) error {
				return cause
			}); !errors.Is(err, cause) {
				t.Fatal("executable verification cause lost", err)
			}
			reader, err := zip.NewReader(bytes.NewReader(first), int64(len(first)))
			if err != nil {
				t.Fatal(err)
			}
			originalSums, err := fs.ReadFile(reader, "SHA256SUMS")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(rewriteZIP(t, first, "SHA256SUMS", originalSums, false, false), first) {
				t.Fatal("no-op corruption control changed canonical archive metadata")
			}
			originalManifest, err := fs.ReadFile(reader, "manifest.json")
			if err != nil {
				t.Fatal(err)
			}
			var manifest Manifest
			if err := json.Unmarshal(originalManifest, &manifest); err != nil {
				t.Fatal(err)
			}
			wrongVersion := manifest
			wrongVersion.Version = "v1.2.4"
			duplicate := manifest
			duplicate.Files = append(slices.Clone(manifest.Files), manifest.Files[0])
			wrongHash := manifest
			wrongHash.Files = slices.Clone(manifest.Files)
			wrongHash.Files[0].SHA256 = strings.Repeat("0", 64)
			for _, bad := range []Manifest{wrongVersion, duplicate, wrongHash} {
				badManifest, err := json.MarshalIndent(bad, "", "  ")
				if err != nil {
					t.Fatal(err)
				}
				badManifest = append(badManifest, '\n')
				badSums := bytes.Replace(originalSums,
					[]byte(fmt.Sprintf("%x  manifest.json", sha256.Sum256(originalManifest))),
					[]byte(fmt.Sprintf("%x  manifest.json", sha256.Sum256(badManifest))), 1)
				badZIP := rewriteZIP(t, first, "manifest.json", badManifest, false, false)
				badZIP = rewriteZIP(t, badZIP, "SHA256SUMS", badSums, false, false)
				if err := validateArchive(badZIP, "v1.2.3", target, operator, verify); err == nil ||
					!strings.Contains(err.Error(), "archive checksum, manifest or reproducibility mismatch") {
					t.Fatal("invalid manifest with matching checksum did not fail exact canonical validation", err)
				}
			}
			var commented bytes.Buffer
			writer := zip.NewWriter(&commented)
			if err := writer.SetComment("noncanonical invocation metadata"); err != nil {
				t.Fatal(err)
			}
			for _, entry := range reader.File {
				if err := writer.Copy(entry); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if err := validateArchive(commented.Bytes(), "v1.2.3", target, operator, verify); err == nil {
				t.Fatal("nonreproducible metadata accepted despite valid inner digests")
			}
			license := []byte("optional source license")
			files["LICENSE"], operator["LICENSE"] = license, license
			if err := validateArchive(build(), "v1.2.3", target, operator, verify); err != nil {
				t.Fatal("canonical optional license refused", err)
			}
			delete(files, "LICENSE")
			delete(operator, "LICENSE")
			for name := range files {
				t.Run("missing/"+name, func(t *testing.T) {
					body := rewriteZIP(t, first, name, nil, true, false)
					if err := validateArchive(body, "v1.2.3", target, operator, verify); err == nil {
						t.Fatal("missing archive payload accepted", name)
					}
				})
			}
			for _, name := range []string{"manifest.json", "SHA256SUMS", "README.md", "sbom.adbind.cdx.json"} {
				t.Run("tampered/"+name, func(t *testing.T) {
					body := rewriteZIP(t, first, name, []byte("corrupt"), false, false)
					if err := validateArchive(body, "v1.2.3", target, operator, verify); err == nil {
						t.Fatal("corrupted archive accepted", name)
					}
					for _, name := range []string{"manifest.json", "SHA256SUMS"} {
						if err := validateArchive(rewriteZIP(t, first, name, nil, true, false), "v1.2.3", target, operator, verify); err == nil {
							t.Fatal("missing archive metadata accepted", name)
						}
					}
				})
			}
			if err := validateArchive(rewriteZIP(t, first, "README.md", nil, false, true), "v1.2.3", target, operator, verify); err == nil {
				t.Fatal("duplicate entry accepted")
			}
			for name := range operator {
				t.Run("stale/"+name, func(t *testing.T) {
					original := files[name]
					files[name] = []byte("self-consistent stale document")
					if err := validateArchive(build(), "v1.2.3", target, operator, verify); err == nil {
						t.Fatal("self-consistent stale canonical document accepted", name)
					}
					files[name] = original
				})
			}
			name := "adbind"
			if target == "windows-amd64" {
				name += ".exe"
			}
			files[name] = []byte("synthetic executable adctl")
			if err := validateArchive(build(), "v1.2.3", target, operator, verify); err == nil {
				t.Fatal("swapped executable accepted")
			}
			files, _ = archiveFixture(t, target)
			files["sbom.adbind.cdx.json"] = files["sbom.adctl.cdx.json"]
			if err := validateArchive(build(), "v1.2.3", target, operator, verify); err == nil {
				t.Fatal("unrelated SBOM accepted")
			}
		})
	}
}

func rewriteZIP(t *testing.T, body []byte, name string, replacement []byte, omit, duplicate bool) []byte {
	t.Helper()
	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for _, entry := range reader.File {
		if entry.Name == name && omit {
			continue
		}
		if entry.Name != name || duplicate {
			if err := writer.Copy(entry); err != nil {
				t.Fatal(err)
			}
			if !duplicate || entry.Name != name {
				continue
			}
		}
		header := entry.FileHeader
		header.Extra = nil // CreateHeader regenerates timestamp extra data.
		file, err := writer.CreateHeader(&header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(replacement); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return output.Bytes()
}

func TestModuleInventoryContract(t *testing.T) {
	for _, body := range []string{
		`{"bomFormat":"CycloneDX"}`,
		`{"bomFormat":"CycloneDX","metadata":{"component":{"name":"other"}},"components":[{}]}`,
		`{"bomFormat":"CycloneDX","metadata":{"component":{"name":"github.com/otuschhoff/adbind"}}}`,
		`null`, `{"bomFormat":"other"}`,
	} {
		if verifyModuleInventory([]byte(body)) == nil {
			t.Fatal("invalid/unrelated module inventory accepted", body)
		}
	}
	if err := verifyModuleInventory([]byte(`{"bomFormat":"CycloneDX","metadata":{"component":{"name":"github.com/otuschhoff/adbind","version":"source-revision"}},"components":[{"name":"dependency"}]}`)); err != nil {
		t.Fatal("module source revision incorrectly equated with linked release version", err)
	}
}

func TestProductionDelivery(t *testing.T) {
	source := os.Getenv("ADBIND_RELEASE_TEST_SOURCE_DIR")
	if source == "" {
		source = filepath.Join("..", "..")
	}
	input := os.Getenv("ADBIND_RELEASE_TEST_DELIVERY_DIR")
	if input == "" {
		t.Skip("explicit fresh complete release fixture not supplied")
	}
	version := os.Getenv("ADBIND_RELEASE_TEST_VERSION")
	dir := t.TempDir()
	fixture, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := fixture.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	inputRoot, err := os.OpenRoot(input)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := inputRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	names, deliveryFilesErr := DeliveryFiles(version, "")
	if deliveryFilesErr != nil {
		t.Fatal(deliveryFilesErr)
	}
	for _, name := range names {
		body, readErr := inputRoot.ReadFile(name)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if writeErr := fixture.WriteFile(name, body, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
	if verifyErr := VerifyDelivery(nil, source, dir, version); verifyErr != nil {
		t.Fatal(verifyErr)
	}
	before, beforeReadErr := fixture.ReadFile("SHA256SUMS")
	if beforeReadErr != nil {
		t.Fatal(beforeReadErr)
	}
	for _, name := range names {
		if renameErr := fixture.Rename(name, name+".held"); renameErr != nil {
			t.Fatal(renameErr)
		}
		if verifyErr := VerifyDelivery(nil, source, dir, version); verifyErr == nil || !strings.Contains(verifyErr.Error(), name) {
			t.Fatal("incomplete real release accepted", name, verifyErr)
		}
		if name != "SHA256SUMS" {
			if finalizeErr := FinalizeDelivery(nil, source, dir, version); finalizeErr == nil {
				t.Fatal("incomplete real release finalized", name)
			}
			got, readErr := fixture.ReadFile("SHA256SUMS")
			if readErr != nil || !bytes.Equal(before, got) {
				t.Fatal("failed finalization changed previous checksums", readErr)
			}
		}
		if renameErr := fixture.Rename(name+".held", name); renameErr != nil {
			t.Fatal(renameErr)
		}
	}
	badDigest := bytes.Clone(before)
	if badDigest[0] == '0' {
		badDigest[0] = '1'
	} else {
		badDigest[0] = '0'
	}
	for _, body := range [][]byte{
		[]byte("bad digest\n"), badDigest,
		before[bytes.IndexByte(before, '\n')+1:],
		append(bytes.Clone(before), []byte(strings.Repeat("0", 64)+"  unlisted.zip\n")...),
		append(bytes.Clone(before), before...),
	} {
		if writeErr := fixture.WriteFile("SHA256SUMS", body, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
		if verifyErr := VerifyDelivery(nil, source, dir, version); verifyErr == nil {
			t.Fatal("corrupt/extra/duplicate outer checksums accepted")
		}
	}
	if finalizeErr := FinalizeDelivery(nil, source, dir, version); finalizeErr != nil {
		t.Fatal(finalizeErr)
	}
	after, afterReadErr := fixture.ReadFile("SHA256SUMS")
	if afterReadErr != nil || !bytes.Equal(before, after) {
		t.Fatal("finalization did not reproduce exact checksum manifest", afterReadErr)
	}
	raw, rawReadErr := fixture.ReadFile("adctl")
	if rawReadErr != nil {
		t.Fatal(rawReadErr)
	}
	image, imageErr := elf.NewFile(bytes.NewReader(raw))
	if imageErr != nil {
		t.Fatal(imageErr)
	}
	note := image.Section(".note.go.buildid")
	if note == nil || note.Size == 0 {
		t.Fatal("fresh Go executable lacks its build ID note")
	}
	modified := bytes.Clone(raw)
	modified[note.Offset+note.Size-1] ^= 1
	if closeErr := image.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	if verifyErr := verifyLinuxExecutable(modified, "adctl", version, "linux-amd64"); verifyErr != nil {
		t.Fatal("hash-link control must retain valid target, command and linked version", verifyErr)
	}
	if writeErr := fixture.WriteFile("adctl", modified, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	if verifyErr := VerifyDelivery(nil, source, dir, version); verifyErr == nil ||
		!strings.Contains(verifyErr.Error(), "differs from the raw Linux amd64 executable") {
		t.Fatal("valid but different raw executable accepted", verifyErr)
	}
}
