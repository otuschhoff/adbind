package releasepkg

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func linuxFixtureFiles() map[string][]byte {
	files := map[string][]byte{"README.txt": []byte(linuxPackageReadme)}
	for _, name := range append(linuxArtifacts(), linuxDocuments()...) {
		files[name] = []byte("public fixture")
	}
	return files
}

func TestLinuxArchiveManifestAndReproducibility(t *testing.T) {
	for _, target := range []string{"linux-amd64", "linux-arm64"} {
		t.Run(target, func(t *testing.T) {
			files := linuxFixtureFiles()
			first, err := archiveLinux(files, "v1.2.3", target)
			if err != nil {
				t.Fatal(err)
			}
			second, err := archiveLinux(files, "v1.2.3", target)
			if err != nil || !bytes.Equal(first, second) {
				t.Fatal("Linux archive is not byte-reproducible", err)
			}
			reader, err := zip.NewReader(bytes.NewReader(first), int64(len(first)))
			if err != nil {
				t.Fatal(err)
			}
			payload := make(map[string][]byte)
			for _, entry := range reader.File {
				mode := os.FileMode(0o644)
				if entry.Name == "adbind" || entry.Name == "adctl" {
					mode = 0o755
				}
				if entry.Mode().Perm() != mode || entry.Modified.Year() != 1980 || !entry.Mode().IsRegular() {
					t.Fatal("unsafe/nonreproducible Linux entry metadata", entry.Name, entry.Mode())
				}
				f, err := entry.Open()
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(f)
				closePackageFixture(t, f)
				if err != nil {
					t.Fatal(err)
				}
				payload[entry.Name] = body
			}
			if len(payload) != len(files)+2 {
				t.Fatal("archive has unlisted or missing files")
			}
			var manifest Manifest
			if err := json.Unmarshal(payload["manifest.json"], &manifest); err != nil {
				t.Fatal(err)
			}
			if manifest.Target != target || manifest.Version != "v1.2.3" || len(manifest.Files) != len(files) {
				t.Fatal("Linux manifest shape/target mismatch")
			}
			for _, entry := range manifest.Files {
				sum := fmt.Sprintf("%x", sha256.Sum256(payload[entry.Name]))
				if entry.SHA256 != sum || entry.Size != len(payload[entry.Name]) ||
					!strings.Contains(string(payload["SHA256SUMS"]), sum+"  "+entry.Name+"\n") {
					t.Fatal("Linux payload digest/size missing or mismatched", entry.Name)
				}
			}
			manifestSum := fmt.Sprintf("%x", sha256.Sum256(payload["manifest.json"]))
			if !strings.Contains(string(payload["SHA256SUMS"]), manifestSum+"  manifest.json\n") {
				t.Fatal("manifest not covered by checksum")
			}
		})
	}
}

func TestLinuxPackageRejectsMissingExtraAndWrongTarget(t *testing.T) {
	for _, name := range append(linuxArtifacts(), linuxDocuments()...) {
		files := linuxFixtureFiles()
		delete(files, name)
		if _, err := archiveLinux(files, "dev", "linux-amd64"); err == nil {
			t.Fatal("missing Linux input accepted", name)
		}
	}
	for _, name := range []string{"machine.keytab", "config.yaml", "local.pem", "private.key", "adbind.test", "../escape", "windows.yaml.example", "LINUX_LDAP_PROXY_JOIN_SPEC.md"} {
		files := linuxFixtureFiles()
		files[name] = []byte("never package")
		if _, err := archiveLinux(files, "dev", "linux-amd64"); err == nil {
			t.Fatal("extra Linux asset accepted", name)
		}
	}
	for _, target := range []string{"windows-amd64", "linux-386", "../linux-amd64", "", "linux-amd64\n"} {
		if _, err := archiveLinux(linuxFixtureFiles(), "dev", target); err == nil {
			t.Fatal("invalid Linux archive target", target)
		}
	}
	if err := verifyLinuxExecutable([]byte("not ELF"), "adbind", "dev", "linux-amd64"); err == nil {
		t.Fatal("non-ELF executable accepted")
	}
	dir := t.TempDir()
	for _, name := range append(linuxArtifacts(), "private.key") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := CollectLinux(nil, dir, dir, "dev", "linux-amd64"); err == nil || !strings.Contains(err.Error(), "exactly") {
		t.Fatal("extra staging credential accepted", err)
	}
}

func TestLinuxProductionArtifacts(t *testing.T) {
	dir := os.Getenv("ADBIND_LINUX_RELEASE_TEST_ARTIFACT_DIR")
	if dir == "" {
		t.Skip("requires explicit fresh Linux release binaries and their actual SBOMs")
	}
	target, version := os.Getenv("ADBIND_LINUX_RELEASE_TEST_TARGET"), os.Getenv("ADBIND_LINUX_RELEASE_TEST_VERSION")
	source := filepath.Join("..", "..")
	files, err := CollectLinux(nil, source, dir, version, target)
	if err != nil {
		t.Fatal(err)
	}
	first, err := archiveLinux(files, version, target)
	if err != nil {
		t.Fatal(err)
	}
	second, err := archiveLinux(files, version, target)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("actual Linux artifact archive not reproducible", err)
	}
	if _, err := CollectLinux(nil, source, dir, "v0.0.0-mismatch", target); err == nil {
		t.Fatal("wrong linked executable version accepted")
	}
	other := "linux-arm64"
	if target == other {
		other = "linux-amd64"
	}
	if _, err := CollectLinux(nil, source, dir, version, other); err == nil {
		t.Fatal("wrong native architecture accepted")
	}
	if err := verifyLinuxExecutable(files["adbind"], "adctl", version, target); err == nil {
		t.Fatal("swapped commands accepted")
	}
	if target != "linux-"+runtime.GOARCH || runtime.GOOS != "linux" {
		return
	}
	checkNativeLinuxArtifacts(t, files, version)
}

func checkNativeLinuxArtifacts(t *testing.T, files map[string][]byte, version string) {
	t.Helper()
	dir := t.TempDir()
	stage, rootErr := os.OpenRoot(dir)
	if rootErr != nil {
		t.Fatal(rootErr)
	}
	t.Cleanup(func() {
		if err := stage.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, name := range []string{"adbind", "adctl"} {
		file, err := stage.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.Write(files[name])
		if err := errors.Join(writeErr, file.Close()); err != nil {
			t.Fatal(err)
		}
	}
	const example = "linux-proxy.yaml.example"
	if err := stage.WriteFile(example, files[example], 0o600); err != nil {
		t.Fatal(err)
	}
	versionChecks := []*exec.Cmd{
		exec.CommandContext(t.Context(), "./adbind", "--version"),
		exec.CommandContext(t.Context(), "./adctl", "--version"),
	}
	for _, command := range versionChecks {
		command.Dir = dir
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), version) {
			t.Fatalf("%s version failed: %v %s", filepath.Base(command.Path), err, output)
		}
	}
	checkConfig := exec.CommandContext(t.Context(), "./adbind", "--config", example, "--check-config")
	checkConfig.Dir = dir
	output, err := checkConfig.CombinedOutput()
	var plan struct {
		Status string `json:"status"`
	}
	if err != nil || json.Unmarshal(output, &plan) != nil || plan.Status != "policy-validated" {
		t.Fatal("actual packaged daemon example did not produce exact valid plan", err, string(output))
	}
}
