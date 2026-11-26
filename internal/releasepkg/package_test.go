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

func closePackageFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil {
		t.Errorf("close package fixture: %v", err)
	}
}

func TestVersion(t *testing.T) {
	for _, value := range []string{"dev", "v1.2.3", "1.2.3", "v1.2.3-rc.1+build.9"} {
		if err := ValidateVersion(value); err != nil {
			t.Fatal(value, err)
		}
	}
	for _, value := range []string{"", "../secret", "v1", "main", "v1.2.3 -X main.version=evil", "v1.2.3\n", strings.Repeat("1", 65), "v1.2.3/", "v1.2.3;echo", "v01.2.3", "v1.2.3-rc..1", "v1.2.3-01", "v1.2.3+build..1"} {
		if ValidateVersion(value) == nil {
			t.Fatalf("accepted invalid version %q", value)
		}
	}
}

func TestExampleCredentials(t *testing.T) {
	for _, body := range []string{
		"kerberos:\n  keytab: actual.keytab\n",
		"ldap:\n  bind_password: secret\n",
		"ldap:\n  tls_ca_file: local.pem\n",
		"logging:\n  tls_private_key: local.key\n",
		"ldap:\n  tls_certificate: local.pem\n",
		"ldap:\n  tls_key_file: local.key\n",
		"logging:\n  auth_token: secret\n",
		"certificate: '-----BEGIN CERTIFICATE-----'\n",
		"x: &secret harmless\ny: *secret\n",
		"password: [secret]\n",
		"keytab: {path: local}\n",
	} {
		if safeExample([]byte(body)) == nil {
			t.Fatalf("accepted sensitive example %q", body)
		}
	}
	if err := safeExample([]byte("domain:\n  dns_domain: example.com\nkerberos:\n  keytab: ''\npassword_cache:\n  enabled: false\n# password: not active\n")); err != nil {
		t.Fatal(err)
	}
}

func TestBoundedRegularInputs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("large"), 0o600); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closePackageFixture(t, root)
	if _, err := read(root, "absent", 100); !errors.Is(err, os.ErrNotExist) || !strings.Contains(err.Error(), "inspect release input") {
		t.Fatalf("missing input lost its operation or cause: %v", err)
	}
	if _, err := read(root, "file", 2); err == nil {
		t.Fatal("oversized input accepted")
	}
	if _, err := read(root, "../outside", 100); err == nil {
		t.Fatal("escape accepted")
	}
	if _, err := read(root, ".", 100); err == nil {
		t.Fatal("directory accepted")
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err == nil {
		if _, err := read(root, "link", 100); err == nil {
			t.Fatal("symlink accepted")
		}
	}
}

func TestWriteOutputPartialOwnership(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closePackageFixture(t, root)
	name := "archive.zip"
	partial := filepath.Join(dir, name+".partial")
	if err := os.WriteFile(partial, []byte("other writer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := writeOutput(nil, dir, name); !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected existing partial output to block creation: %v", err)
	}
	if body, err := root.ReadFile(name + ".partial"); err != nil || string(body) != "other writer" {
		t.Fatalf("foreign partial output changed: %q, %v", body, err)
	}
	if err := os.Remove(partial); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := writeOutput(nil, dir, name); err == nil {
		t.Fatal("published over directory")
	}
	if _, err := os.Stat(partial); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("failed publication did not clean up owned partial output: %v", err)
	}
}

func fixtureFiles() map[string][]byte {
	return map[string][]byte{
		"adbind.exe": []byte("binary1"), "adctl.exe": []byte("binary2"),
		"config.yaml.example":  []byte("domain:\n  dns_domain: example.com\n"),
		"windows.yaml.example": []byte("domain:\n  dns_domain: example.com\n"),
		"README.txt":           []byte(packageReadme),
		"DEPLOYMENT_GUIDE.md":  []byte("operators"), "LOGGING.md": []byte("logging"),
		"LOGGING_QUICK_REFERENCE.md":     []byte("reference"),
		"README.md":                      []byte("overview"),
		"REFACTORING.md":                 []byte("implementation decisions and qualification"),
		"LINUX_QUERY_PROTOCOL_DESIGN.md": []byte("query protocol decisions"),
		QuerySupportFile:                 []byte("public catalog fixture"),
		"sbom.adbind.cdx.json":           []byte(`{"bomFormat":"CycloneDX"}`),
		"sbom.adctl.cdx.json":            []byte(`{"bomFormat":"CycloneDX"}`),
	}
}

func TestArchiveManifestAndReproducibility(t *testing.T) {
	files := fixtureFiles()
	first, err := archive(files, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	second, err := archive(files, "v1.2.3")
	if err != nil || !bytes.Equal(first, second) {
		t.Fatal("archive is not reproducible", err)
	}
	reader, err := zip.NewReader(bytes.NewReader(first), int64(len(first)))
	if err != nil {
		t.Fatal(err)
	}
	if len(reader.File) != len(files)+2 {
		t.Fatalf("archive has %d entries", len(reader.File))
	}
	payload := make(map[string][]byte)
	for _, entry := range reader.File {
		if entry.Mode().Perm() != 0o644 || entry.Modified.Year() != 1980 {
			t.Fatalf("nonreproducible metadata for %s", entry.Name)
		}
		f, err := entry.Open()
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		_, err = b.ReadFrom(f)
		closePackageFixture(t, f)
		if err != nil {
			t.Fatal(err)
		}
		payload[entry.Name] = b.Bytes()
	}
	var manifest Manifest
	if err := json.Unmarshal(payload["manifest.json"], &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "v1.2.3" || manifest.Target != "windows-amd64" || len(manifest.Files) != len(files) {
		t.Fatalf("invalid manifest %+v", manifest)
	}
	for _, entry := range manifest.Files {
		body := payload[entry.Name]
		if len(body) != entry.Size || fmt.Sprintf("%x", sha256.Sum256(body)) != entry.SHA256 {
			t.Fatalf("manifest digest mismatch: %s", entry.Name)
		}
		if !strings.Contains(string(payload["SHA256SUMS"]), entry.SHA256+"  "+entry.Name+"\n") {
			t.Fatal("checksum omitted", entry.Name)
		}
	}
}

func TestWindowsExampleRequiredAndLicenseManifest(t *testing.T) {
	files := fixtureFiles()
	delete(files, "windows.yaml.example")
	if _, err := archive(files, "v1.2.3"); err == nil {
		t.Fatal("missing Windows example accepted")
	}
	files = fixtureFiles()
	files["LICENSE"] = []byte("license fixture")
	body, err := archive(files, "v1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatal(err)
	}
	if len(reader.File) != len(files)+2 {
		t.Fatal("optional license missing from archive")
	}
	if !strings.Contains(string(files["README.txt"]), "Linux only") ||
		!strings.Contains(string(files["README.txt"]), "windows.yaml.example") {
		t.Fatal("package README does not distinguish platform examples")
	}
}

func TestOperatorSourceWhitelist(t *testing.T) {
	dir := t.TempDir()
	for _, name := range append(documents(), "config.yaml.example") {
		body := []byte("# public fixture\n")
		if name == QuerySupportFile {
			var err error
			body, err = QuerySupport(filepath.Join("..", ".."))
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, rootOpenErr := os.OpenRoot(dir)
	if rootOpenErr != nil {
		t.Fatal(rootOpenErr)
	}
	defer closePackageFixture(t, root)
	if _, missingSourceErr := operatorFiles(root); missingSourceErr == nil {
		t.Fatal("absent Windows source accepted")
	}
	if writeExampleErr := os.WriteFile(filepath.Join(dir, "windows.yaml.example"), []byte("domain:\n  dns_domain: example.com\n"), 0o600); writeExampleErr != nil {
		t.Fatal(writeExampleErr)
	}
	if writeKeytabErr := os.WriteFile(filepath.Join(dir, "local.keytab"), []byte("never package"), 0o600); writeKeytabErr != nil {
		t.Fatal(writeKeytabErr)
	}
	files, operatorErr := operatorFiles(root)
	if operatorErr != nil {
		t.Fatal(operatorErr)
	}
	if len(files) != len(documents())+3 || files["windows.yaml.example"] == nil || files["config.yaml.example"] == nil ||
		files["DEPLOYMENT_GUIDE.md"] == nil || files["README.md"] == nil || files["REFACTORING.md"] == nil {
		t.Fatal("operator manifest incorrect", files)
	}
	if writeLicenseErr := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("license fixture"), 0o600); writeLicenseErr != nil {
		t.Fatal(writeLicenseErr)
	}
	files, licenseOperatorErr := operatorFiles(root)
	if licenseOperatorErr != nil || files["LICENSE"] == nil {
		t.Fatal("source license not included", licenseOperatorErr)
	}
	if writePrivateKeyErr := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("-----BEGIN PRIVATE KEY-----"), 0o600); writePrivateKeyErr != nil {
		t.Fatal(writePrivateKeyErr)
	}
	if _, sensitiveSourceErr := operatorFiles(root); sensitiveSourceErr == nil {
		t.Fatal("sensitive optional source accepted")
	}
	if restoreLicenseErr := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("license fixture"), 0o600); restoreLicenseErr != nil {
		t.Fatal(restoreLicenseErr)
	}
	if err := os.WriteFile(filepath.Join(dir, "windows.yaml.example"), []byte("kerberos:\n  keytab: local.keytab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := operatorFiles(root); err == nil {
		t.Fatal("sensitive Windows source accepted")
	}
}

func TestLinkedOperatorDocumentsRequiredAndBounded(t *testing.T) {
	dir := t.TempDir()
	for _, name := range append(documents(), "config.yaml.example", "windows.yaml.example") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("# public fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer closePackageFixture(t, root)
	for _, name := range []string{"README.md", "REFACTORING.md"} {
		if err := root.Remove(name); err != nil {
			t.Fatal(err)
		}
		if _, err := operatorFiles(root); err == nil || !strings.Contains(err.Error(), name) {
			t.Fatal("missing linked operator document accepted", name, err)
		}
		file, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		err = file.Truncate(maxOperatorBytes + 1)
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			t.Fatal(err, closeErr)
		}
		if _, err := operatorFiles(root); err == nil || !strings.Contains(err.Error(), "bounded") {
			t.Fatal("oversized linked operator document accepted", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte("public fixture\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWindowsOperatorDocumentsFromCheckout(t *testing.T) {
	root, err := os.OpenRoot(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	defer closePackageFixture(t, root)
	files, err := operatorFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if files["REFACTORING.md"] == nil {
		t.Fatal("consolidated implementation document omitted")
	}
}

func TestCanonicalInventory(t *testing.T) {
	first, err := canonicalSBOM([]byte(`{"bomFormat":"CycloneDX","serialNumber":"random1","metadata":{"timestamp":"now","component":{"name":"adbind"}},"components":[{"name":"dependency"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	second, err := canonicalSBOM([]byte(`{"components":[{"name":"dependency"}],"metadata":{"component":{"name":"adbind"},"timestamp":"later"},"serialNumber":"random2","bomFormat":"CycloneDX"}`))
	if err != nil || !bytes.Equal(first, second) || !bytes.Contains(first, []byte("dependency")) {
		t.Fatal("inventory normalization lost components or is nondeterministic", err)
	}
	for _, body := range []string{`{"bomFormat":"other"}`, `{"bomFormat":`, `null`} {
		if _, err := canonicalSBOM([]byte(body)); err == nil {
			t.Fatal("invalid inventory accepted", body)
		}
	}
}

func TestInventoryBoundToExecutable(t *testing.T) {
	executable := []byte("production")
	body := []byte(fmt.Sprintf(`{"metadata":{"component":{"version":"v1.2.3"},"properties":[{"name":"cdx:gomod:binary:hash:SHA-256","value":"%x"},{"name":"cdx:gomod:binary:name","value":"adbind.exe"}]}}`, sha256.Sum256(executable)))
	if err := verifyInventory(body, executable, "adbind.exe", "v1.2.3"); err != nil {
		t.Fatal(err)
	}
	for _, check := range []struct {
		executable []byte
		name       string
		version    string
	}{
		{[]byte("other"), "adbind.exe", "v1.2.3"},
		{executable, "adctl.exe", "v1.2.3"},
		{executable, "adbind.exe", "v1.2.4"},
	} {
		if verifyInventory(body, check.executable, check.name, check.version) == nil {
			t.Fatal("unrelated inventory accepted")
		}
	}
	for _, property := range []string{
		`{"name":"cdx:gomod:binary:hash:SHA-256","value":"wrong"},`,
		`{"name":"cdx:gomod:binary:name","value":"other.exe"},`,
	} {
		duplicate := strings.Replace(string(body), `"properties":[`, `"properties":[`+property, 1)
		if verifyInventory([]byte(duplicate), executable, "adbind.exe", "v1.2.3") == nil {
			t.Fatal("ambiguous duplicate inventory binding accepted")
		}
	}
}

func TestRejectUnlistedAssets(t *testing.T) {
	for _, name := range []string{"machine.keytab", "testcert.pem", "private.key", "config.yaml", "local.yaml", "../escape", "testdata/cert.pem", "extra.exe", "WINDOWS_DAEMON_SPEC.md"} {
		files := fixtureFiles()
		files[name] = []byte("sensitive")
		if _, err := archive(files, "v1.2.3"); err == nil {
			t.Fatal("extra entry accepted", name)
		}
		delete(files, "adbind.exe")
		if _, err := archive(files, "v1.2.3"); err == nil {
			t.Fatal("substituted entry accepted", name)
		}
	}
	dir := t.TempDir()
	for _, name := range append(artifacts(), "local.keytab") {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Collect(dir, dir, "v1.2.3"); err == nil || !strings.Contains(err.Error(), "exactly") {
		t.Fatal("extra staging asset accepted", err)
	}
}

// CI supplies freshly built production artifacts, never an installed service.
func TestProductionArtifacts(t *testing.T) {
	dir := os.Getenv("ADBIND_RELEASE_TEST_ARTIFACT_DIR")
	if dir == "" {
		t.Skip("explicit fresh release artifact fixture not supplied")
	}
	version := os.Getenv("ADBIND_RELEASE_TEST_VERSION")
	source := os.Getenv("ADBIND_RELEASE_TEST_SOURCE_DIR")
	if source == "" {
		source = filepath.Join("..", "..")
	}
	files, err := Collect(source, dir, version)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := archive(files, version); err != nil {
		t.Fatal(err)
	}
	if err := verifyExecutable(files["adbind.exe"], "adctl.exe", version); err == nil || !strings.Contains(err.Error(), "expected command") {
		t.Fatal("swapped Windows commands did not fail command identity validation", err)
	}
	if _, err := Collect(source, dir, "v0.0.0-mismatch"); err == nil {
		t.Fatal("mismatched embedded versions accepted")
	}
	if runtime.GOOS == "windows" {
		versionChecks := []*exec.Cmd{
			exec.CommandContext(t.Context(), `.\adbind.exe`, "--version"),
			exec.CommandContext(t.Context(), `.\adctl.exe`, "--version"),
		}
		for _, command := range versionChecks {
			command.Dir = dir
			output, err := command.CombinedOutput()
			if err != nil || !strings.Contains(string(output), version) {
				t.Fatalf("%s --version: %s (%v)", filepath.Base(command.Path), output, err)
			}
		}
	}
}
