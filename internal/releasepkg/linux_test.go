package releasepkg

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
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
	for _, name := range append(append([]string{}, linuxArtifacts...), linuxDocuments...) {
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
				mode := os.FileMode(0644)
				if entry.Name == "adbind" || entry.Name == "adctl" {
					mode = 0755
				}
				if entry.Mode().Perm() != mode || entry.Modified.Year() != 1980 || !entry.Mode().IsRegular() {
					t.Fatal("unsafe/nonreproducible Linux entry metadata", entry.Name, entry.Mode())
				}
				f, err := entry.Open()
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(f)
				f.Close()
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
	for _, name := range append(append([]string{}, linuxArtifacts...), linuxDocuments...) {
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
	for _, name := range append(append([]string{}, linuxArtifacts...), "private.key") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := CollectLinux(dir, dir, "dev", "linux-amd64"); err == nil || !strings.Contains(err.Error(), "exactly") {
		t.Fatal("extra staging credential accepted", err)
	}
}

func TestLinuxExampleCredentialPlaceholdersAndSchema(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "linux-proxy.yaml.example"))
	if err != nil {
		t.Fatal(err)
	}
	if err := safeLinuxExample(body); err != nil {
		t.Fatal("public deployment example refused", err)
	}
	if safeExample(body) == nil {
		t.Fatal("Linux placeholder exception weakened Windows example policy")
	}
	for _, change := range []string{
		strings.ReplaceAll(string(body), "/var/lib/adbind-credentials/machine.keytab", "/etc/krb5.keytab"),
		string(body) + "\npassword: secret\n",
		string(body) + "\nunknown: true\n",
		strings.ReplaceAll(string(body), "tls_revocation: none", "tls_ca_file: /actual/ca.pem"),
		strings.ReplaceAll(string(body), "use_tls: true", "use_tls: false"),
		string(body) + "\nlocal: '-----BEGIN PRIVATE KEY-----'\n",
	} {
		if err := safeLinuxExample([]byte(change)); err == nil {
			t.Fatal("sensitive or invalid Linux example accepted")
		}
	}
}

func TestLinuxOperatorAllowlistAndLicense(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "deploy"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range linuxDocuments {
		body, err := os.ReadFile(filepath.Join("..", "..", name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "local.keytab"), []byte("private fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	files, err := linuxOperatorFiles(root)
	if err != nil || len(files) != len(linuxDocuments)+1 || files["local.keytab"] != nil || files["REFACTORING.md"] == nil {
		t.Fatal("Linux operator allowlist failed", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("public license fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	files, err = linuxOperatorFiles(root)
	if err != nil || files["LICENSE"] == nil {
		t.Fatal("optional license omitted", err)
	}
	if err := root.Remove("deploy/adbind-shared.service"); err != nil {
		t.Fatal(err)
	}
	if _, err := linuxOperatorFiles(root); err == nil {
		t.Fatal("missing hardened unit accepted")
	}
}

func TestLinuxProductionArtifacts(t *testing.T) {
	dir := os.Getenv("ADBIND_LINUX_RELEASE_TEST_ARTIFACT_DIR")
	if dir == "" {
		t.Skip("requires explicit fresh Linux release binaries and their actual SBOMs")
	}
	target, version := os.Getenv("ADBIND_LINUX_RELEASE_TEST_TARGET"), os.Getenv("ADBIND_LINUX_RELEASE_TEST_VERSION")
	source := filepath.Join("..", "..")
	files, err := CollectLinux(source, dir, version, target)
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
	if _, err := CollectLinux(source, dir, "v0.0.0-mismatch", target); err == nil {
		t.Fatal("wrong linked executable version accepted")
	}
	other := "linux-arm64"
	if target == other {
		other = "linux-amd64"
	}
	if _, err := CollectLinux(source, dir, version, other); err == nil {
		t.Fatal("wrong native architecture accepted")
	}
	if err := verifyLinuxExecutable(files["adbind"], "adctl", version, target); err == nil {
		t.Fatal("swapped commands accepted")
	}
	if target == "linux-"+runtime.GOARCH && runtime.GOOS == "linux" {
		for _, name := range []string{"adbind", "adctl"} {
			path, err := filepath.Abs(filepath.Join(dir, name))
			if err != nil {
				t.Fatal(err)
			}
			output, err := exec.CommandContext(t.Context(), path, "--version").CombinedOutput()
			if err != nil || !strings.Contains(string(output), version) {
				t.Fatalf("%s version failed: %v %s", name, err, output)
			}
		}
		path, err := filepath.Abs(filepath.Join(dir, "adbind"))
		if err != nil {
			t.Fatal(err)
		}
		example, err := filepath.Abs(filepath.Join(source, "linux-proxy.yaml.example"))
		if err != nil {
			t.Fatal(err)
		}
		output, err := exec.CommandContext(t.Context(), path, "--config", example, "--check-config").CombinedOutput()
		var plan struct {
			Status string `json:"status"`
		}
		if err != nil || json.Unmarshal(output, &plan) != nil || plan.Status != "policy-validated" {
			t.Fatal("actual packaged daemon example did not produce exact valid plan", err, string(output))
		}
	}
}
