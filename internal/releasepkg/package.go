// Package releasepkg produces bounded, reproducible release archives.
package releasepkg

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/internal/eventresource"
	"github.com/otuschhoff/adbind/pkg/logging"
)

var versionPattern = regexp.MustCompile(`^(dev|v?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*)?(\+[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*)?)$`)

const (
	targetWindowsAMD64 = "windows-amd64"
	targetLinuxAMD64   = "linux-amd64"
	targetLinuxARM64   = "linux-arm64"

	binAdbind    = "adbind"
	binAdctl     = "adctl"
	binAdbindExe = "adbind.exe"
	binAdctlExe  = "adctl.exe"
	readmeFile   = "README.txt"

	maxVersionLen    = 64
	maxOperatorBytes = 8 << 20
	maxArchiveBytes  = 384 << 20
	maxBinaryBytes   = 128 << 20
	maxSBOMBytes     = 16 << 20
	stringHeaderSize = 16
	stringLenOffset  = 8
)

// ValidateVersion accepts dev or a bounded semantic release version.
func ValidateVersion(version string) error {
	if len(version) > maxVersionLen || !versionPattern.MatchString(version) {
		return errors.New("release version must be dev or a bounded semantic version")
	}
	beforeBuild, _, _ := strings.Cut(version, "+")
	if _, prerelease, ok := strings.Cut(beforeBuild, "-"); ok {
		for identifier := range strings.SplitSeq(prerelease, ".") {
			numeric := strings.Trim(identifier, "0123456789") == ""
			if numeric && len(identifier) > 1 && identifier[0] == '0' {
				return errors.New("numeric prerelease identifiers must not have leading zeros")
			}
		}
	}
	return nil
}

// Source names are deliberately not caller configurable. Never recursively copy
// a checkout, dist directory, installed configuration, or developer credentials.
func documents() []string {
	return []string{
		"DEPLOYMENT_GUIDE.md", "LOGGING.md", "LOGGING_QUICK_REFERENCE.md", "README.md", "REFACTORING.md",
		"LINUX_QUERY_PROTOCOL_DESIGN.md", QuerySupportFile,
	}
}

func artifacts() []string {
	return []string{binAdbindExe, binAdctlExe, "sbom.adbind.cdx.json", "sbom.adctl.cdx.json"}
}

const packageReadme = `adbind Windows amd64 release

Use windows.yaml.example as the Windows configuration starting point.
config.yaml.example is preserved for reference and is Linux only;
do not use it as the Windows service configuration.

Read DEPLOYMENT_GUIDE.md before installing, enabling, or upgrading a service.
The guide describes configuration, elevation, risk acknowledgments and rollback.
README.md describes runtime policy; REFACTORING.md summarizes implementation
decisions and outstanding qualification.
The package supplies no credentials, keytabs, certificates or private keys.
Provision approved credentials separately; never place them in a release archive.

Both executable versions are recorded in manifest.json. Each executable embeds
its Event Log provider resources; no developer resource compiler is required.
SHA256SUMS covers the payload and manifest. The two CycloneDX inventories are
bound to their executable hashes. Validate the externally supplied release
checksum/provenance before execution.
`

// Entry records the size and SHA-256 digest of one archive payload file.
type Entry struct {
	Name   string `json:"name"`
	Size   int    `json:"size"`
	SHA256 string `json:"sha256"`
}

// Manifest binds a release version and target to its payload entries.
type Manifest struct {
	Version string  `json:"version"`
	Target  string  `json:"target"`
	Files   []Entry `json:"files"`
}

func read(root *os.Root, name string, limit int64) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil {
		return nil, fmt.Errorf("inspect release input %q: %w", name, err)
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s must be a bounded regular file, not a link", name)
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open release input %q: %w", name, err)
	}
	body, err := io.ReadAll(io.LimitReader(f, limit+1))
	closeErr := f.Close()
	if err == nil && int64(len(body)) > limit {
		err = fmt.Errorf("%s exceeds input limit", name)
	}
	if err = errors.Join(err, closeErr); err != nil {
		return body, fmt.Errorf("read release input %q: %w", name, err)
	}
	return body, nil
}

func safeText(body []byte) error {
	if bytes.Contains(body, []byte("-----BEGIN ")) || bytes.ContainsRune(body, 0) {
		return errors.New("credential material or binary data in operator text")
	}
	return nil
}

func safeExample(body []byte) error {
	return safeExampleWithKeytab(body, "")
}

func safeExampleWithKeytab(body []byte, approvedKeytab string) error {
	if err := safeText(body); err != nil {
		return err
	}
	var node yaml.Node
	if err := yaml.Unmarshal(body, &node); err != nil {
		return fmt.Errorf("decode example configuration: %w", err)
	}
	return verifyExampleNode(&node, approvedKeytab)
}

func verifyExampleNode(node *yaml.Node, approvedKeytab string) error {
	if node == nil {
		return nil
	}
	if node.Kind == yaml.AliasNode {
		return errors.New("aliases are not allowed in release examples")
	}
	if node.Kind == yaml.MappingNode {
		if err := verifyExampleMapping(node.Content, approvedKeytab); err != nil {
			return err
		}
	}
	for _, child := range node.Content {
		if err := verifyExampleNode(child, approvedKeytab); err != nil {
			return err
		}
	}
	return nil
}

func verifyExampleMapping(entries []*yaml.Node, approvedKeytab string) error {
	for i := 0; i+1 < len(entries); i += 2 {
		key, value := strings.ToLower(entries[i].Value), entries[i+1]
		if key == "keytab" && approvedKeytab != "" && value.Kind == yaml.ScalarNode && value.Value == approvedKeytab {
			continue
		}
		if exampleCredentialField(key) && (value.Kind != yaml.ScalarNode || (value.Value != "" && value.Tag != "!!null")) {
			return fmt.Errorf("credential field %s is not empty", key)
		}
	}
	return nil
}

func exampleCredentialField(key string) bool {
	return key == "password" || strings.HasSuffix(key, "_password") ||
		key == "secret" || strings.HasSuffix(key, "_secret") ||
		key == "token" || strings.HasSuffix(key, "_token") ||
		strings.Contains(key, "keytab") || strings.Contains(key, "private_key") ||
		strings.Contains(key, "key_file") || strings.Contains(key, "cert_file") ||
		strings.Contains(key, "certificate") || key == "cert" || strings.Contains(key, "ca_file")
}

func canonicalSBOM(body []byte) ([]byte, error) {
	var inventory map[string]any
	if err := json.Unmarshal(body, &inventory); err != nil {
		return nil, fmt.Errorf("decode CycloneDX inventory: %w", err)
	}
	if inventory["bomFormat"] != "CycloneDX" {
		return nil, errors.New("inventory must be CycloneDX JSON")
	}
	// Generation time and random serial identify an invocation, not a build.
	// Leave binary/component hashes and dependency inventories intact.
	delete(inventory, "serialNumber")
	if metadata, ok := inventory["metadata"].(map[string]any); ok {
		delete(metadata, "timestamp")
	}
	result, err := json.MarshalIndent(inventory, "", "  ")
	return append(result, '\n'), err
}

func verifyInventory(body, executable []byte, name, version string) error {
	var inventory struct {
		Metadata struct {
			Component struct {
				Version string `json:"version"`
			} `json:"component"`
			Properties []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			} `json:"properties"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(body, &inventory); err != nil {
		return fmt.Errorf("decode executable inventory: %w", err)
	}
	if inventory.Metadata.Component.Version != version {
		return errors.New("inventory component does not match requested version")
	}
	want := digestHex(executable)
	hashOK, nameOK := false, false
	hashes, names := 0, 0
	for _, property := range inventory.Metadata.Properties {
		switch property.Name {
		case "cdx:gomod:binary:hash:SHA-256":
			hashOK = property.Value == want
			hashes++
		case "cdx:gomod:binary:name":
			nameOK = property.Value == name
			names++
		}
	}
	if !hashOK || !nameOK || hashes != 1 || names != 1 {
		return errors.New("inventory is not bound to the packaged executable")
	}
	return nil
}

func verifyExecutable(body []byte, name, version string) error {
	image, err := pe.NewFile(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	// NewFile parses the in-memory reader; unlike pe.Open, it owns no file.
	if image.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return fmt.Errorf("%s is not Windows amd64", name)
	}
	resource := image.Section(".rsrc")
	if resource == nil {
		return fmt.Errorf("%s lacks embedded provider resources", name)
	}
	data, err := resource.Data()
	if err != nil {
		return fmt.Errorf("read Windows event resource section: %w", err)
	}
	object, err := eventresource.Object("amd64", logging.EventLegacy, logging.EventSink)
	if err != nil {
		return fmt.Errorf("construct expected event resource: %w", err)
	}
	// The data-entry RVA is relocated by the linker. The message block itself
	// must match every checked-in stable event ID and insertion template.
	if !bytes.Contains(data, object[60+88:len(object)-32]) {
		return fmt.Errorf("%s has unexpected provider messages", name)
	}
	info, err := buildinfo.Read(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("read Windows executable build information: %w", err)
	}
	settings := make(map[string]string)
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	if settings["GOOS"] != "windows" || settings["GOARCH"] != "amd64" {
		return fmt.Errorf("%s has unexpected Go target", name)
	}
	if info.Path != "github.com/otuschhoff/adbind/cmd/"+strings.TrimSuffix(name, ".exe") {
		return fmt.Errorf("%s does not contain the expected command", name)
	}
	if err := linkedVersion(image, version); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

// Go intentionally omits -ldflags from build metadata with -trimpath. Check
// the actual linked Go string, not an incidental occurrence of version text.
func linkedVersion(image *pe.File, version string) error {
	header, ok := image.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return errors.New("missing amd64 image header")
	}
	for _, symbol := range image.Symbols {
		if symbol.Name != "main.version" {
			continue
		}
		section := int(symbol.SectionNumber) - 1
		if section < 0 || section >= len(image.Sections) {
			break
		}
		data, err := image.Sections[section].Data()
		if err != nil {
			return fmt.Errorf("read version symbol section: %w", err)
		}
		offset := uint64(symbol.Value)
		if offset > uint64(len(data)) || uint64(len(data))-offset < stringHeaderSize {
			break
		}
		address := binary.LittleEndian.Uint64(data[offset:])
		length := binary.LittleEndian.Uint64(data[offset+stringLenOffset:])
		if address < header.ImageBase || length != uint64(len(version)) {
			break
		}
		return verifyPEVersionString(image.Sections, address-header.ImageBase, version)
	}
	return errors.New("linked main.version does not match requested release version")
}

func verifyPEVersionString(sections []*pe.Section, rva uint64, version string) error {
	length := uint64(len(version))
	for _, section := range sections {
		start := uint64(section.VirtualAddress)
		if rva < start || rva-start > uint64(section.Size) {
			continue
		}
		body, err := section.Data()
		if err != nil {
			return fmt.Errorf("read linked version string section: %w", err)
		}
		offset := rva - start
		if offset <= uint64(len(body)) && length <= uint64(len(body))-offset &&
			string(body[offset:offset+length]) == version {
			return nil
		}
	}
	return errors.New("linked main.version does not match requested release version")
}

// Collect rejects extra artifacts rather than silently packaging an ambiguous
// staging directory. Checkout extras are never visited; only whitelisted files
// are opened through rooted, bounded paths.
func Collect(sourceDir, artifactDir, version string) (map[string][]byte, error) {
	if err := ValidateVersion(version); err != nil {
		return nil, err
	}
	source, err := os.OpenRoot(sourceDir)
	if err != nil {
		return nil, fmt.Errorf("open Windows release source: %w", err)
	}
	files, err := collectWindows(source, sourceDir, artifactDir, version)
	return files, finishReleaseRoot(source, "Windows release source", err)
}

func finishReleaseRoot(root *os.Root, label string, err error) error {
	if closeErr := root.Close(); closeErr != nil {
		return errors.Join(err, fmt.Errorf("close %s: %w", label, closeErr))
	}
	return err
}

func collectWindows(source *os.Root, sourceDir, artifactDir, version string) (map[string][]byte, error) {
	files, err := collectArtifacts(artifactDir, artifacts(), version, ".exe", verifyExecutable)
	if err != nil {
		return nil, err
	}
	if supportErr := VerifyQuerySupport(sourceDir); supportErr != nil {
		return nil, supportErr
	}
	operator, err := operatorFiles(source)
	if err != nil {
		return nil, err
	}
	maps.Copy(files, operator)
	return files, nil
}

func collectArtifacts(artifactDir string, names []string, version, suffix string, verify func([]byte, string, string) error) (map[string][]byte, error) {
	staging, err := os.OpenRoot(artifactDir)
	if err != nil {
		return nil, fmt.Errorf("open artifact staging root: %w", err)
	}
	files, err := readArtifacts(staging, names, version, suffix, verify)
	return files, finishReleaseRoot(staging, "artifact staging root", err)
}

func readArtifacts(staging *os.Root, names []string, version, suffix string, verify func([]byte, string, string) error) (map[string][]byte, error) {
	dir, err := staging.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open staging directory for enumeration: %w", err)
	}
	entries, err := dir.ReadDir(len(names) + 1)
	closeErr := dir.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("enumerate staged artifacts: %w", errors.Join(err, closeErr))
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close staging directory after enumeration: %w", closeErr)
	}
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		allowed[name] = true
	}
	if len(entries) != len(names) {
		return nil, errors.New("artifact directory must contain exactly two executables and their SBOMs")
	}
	for _, entry := range entries {
		if !allowed[entry.Name()] {
			return nil, fmt.Errorf("unexpected artifact %s", entry.Name())
		}
	}
	files := make(map[string][]byte, len(names))
	for _, name := range names {
		body, err := readArtifact(staging, name, version, suffix, verify, files)
		if err != nil {
			return nil, err
		}
		files[name] = body
	}
	return files, nil
}

func readArtifact(staging *os.Root, name, version, suffix string, verify func([]byte, string, string) error, files map[string][]byte) ([]byte, error) {
	body, err := read(staging, name, inputLimit(name))
	if err != nil {
		return nil, err
	}
	stem, isSBOM := strings.CutPrefix(name, "sbom.")
	if !isSBOM {
		return body, verify(body, name, version)
	}
	body, err = canonicalSBOM(body)
	if err != nil {
		return nil, err
	}
	executable := strings.TrimSuffix(stem, ".cdx.json") + suffix
	return body, verifyInventory(body, files[executable], executable, version)
}

func addOptionalLicense(source *os.Root, files map[string][]byte, label string) error {
	if _, licenseStatErr := source.Lstat("LICENSE"); licenseStatErr == nil {
		body, readErr := read(source, "LICENSE", maxOperatorBytes)
		if readErr != nil {
			return readErr
		}
		if textErr := safeText(body); textErr != nil {
			return textErr
		}
		files["LICENSE"] = body
	} else if !errors.Is(licenseStatErr, os.ErrNotExist) {
		return fmt.Errorf("inspect optional %s release license: %w", label, licenseStatErr)
	}
	return nil
}

func operatorFiles(source *os.Root) (map[string][]byte, error) {
	files := map[string][]byte{readmeFile: []byte(packageReadme)}
	for _, name := range append(documents(), "config.yaml.example", "windows.yaml.example") {
		body, err := read(source, name, maxOperatorBytes)
		if err != nil {
			return nil, err
		}
		switch {
		case strings.HasSuffix(name, ".yaml.example"):
			err = safeExample(body)
		case name == QuerySupportFile:
			err = validateQuerySupport(body)
		default:
			err = safeText(body)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		files[name] = body
	}
	if err := addOptionalLicense(source, files, "Windows"); err != nil {
		return nil, err
	}
	return files, nil
}

func archive(files map[string][]byte, version string) ([]byte, error) {
	return archivePayload(files, version, targetWindowsAMD64, archiveNames(targetWindowsAMD64))
}

func archiveNames(target string) []string {
	if target == targetWindowsAMD64 {
		expected := append([]string{readmeFile, binAdbindExe, binAdctlExe, "windows.yaml.example", "config.yaml.example"}, documents()...)
		return append(expected, "sbom.adbind.cdx.json", "sbom.adctl.cdx.json")
	}
	expected := append([]string{readmeFile}, linuxArtifacts()...)
	return append(expected, linuxDocuments()...)
}

func digestHex(body []byte) string {
	hash := sha256.Sum256(body)
	return hex.EncodeToString(hash[:])
}

func appendChecksum(sums *strings.Builder, name, digest string) {
	sums.WriteString(digest)
	sums.WriteString("  ")
	sums.WriteString(name)
	sums.WriteByte('\n')
}

func archivePayload(files map[string][]byte, version, target string, expected []string) ([]byte, error) {
	if _, ok := files["LICENSE"]; ok {
		expected = append(expected, "LICENSE")
	}
	if len(files) != len(expected) {
		return nil, errors.New("archive does not match explicit manifest")
	}
	manifest := Manifest{Version: version, Target: target, Files: make([]Entry, 0, len(expected))}
	var sums strings.Builder
	for _, name := range expected {
		body, ok := files[name]
		if !ok {
			return nil, fmt.Errorf("missing manifest entry %s", name)
		}
		sum := digestHex(body)
		manifest.Files = append(manifest.Files, Entry{Name: name, Size: len(body), SHA256: sum})
		appendChecksum(&sums, name, sum)
	}
	manifestBody, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode release manifest: %w", err)
	}
	payload := make(map[string][]byte, len(files)+2)
	maps.Copy(payload, files)
	payload["manifest.json"] = append(manifestBody, '\n')
	appendChecksum(&sums, "manifest.json", digestHex(payload["manifest.json"]))
	payload["SHA256SUMS"] = []byte(sums.String())
	return zipPayload(payload, target)
}

func zipPayload(payload map[string][]byte, target string) ([]byte, error) {
	names := slices.Sorted(maps.Keys(payload))
	var output bytes.Buffer
	writer := zip.NewWriter(&output)
	for _, name := range names {
		header := &zip.FileHeader{Name: name, Method: zip.Deflate}
		header.Modified = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
		header.SetMode(0o644)
		if strings.HasPrefix(target, "linux-") && (name == binAdbind || name == binAdctl) {
			header.SetMode(0o755)
		}
		entry, err := writer.CreateHeader(header)
		if err != nil {
			return nil, fmt.Errorf("create archive entry %q: %w", name, err)
		}
		data := payload[name]
		if n, err := entry.Write(data); err != nil || n != len(data) {
			if err == nil {
				err = io.ErrShortWrite
			}
			return nil, fmt.Errorf("write archive entry %q: %w", name, err)
		}
	}
	if err := writer.Close(); err != nil {
		return nil, fmt.Errorf("finish release archive: %w", err)
	}
	return output.Bytes(), nil
}

// Build collects, manifests, and writes a reproducible Windows amd64 release archive.
func Build(sourceDir, artifactDir, outputDir, version string) (string, error) {
	files, err := Collect(sourceDir, artifactDir, version)
	if err != nil {
		return "", err
	}
	body, err := archive(files, version)
	if err != nil {
		return "", err
	}
	return writeOutput(body, outputDir, "adbind-"+version+"-windows-amd64.zip")
}

func writeOutput(body []byte, outputDir, name string) (string, error) {
	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return "", fmt.Errorf("create release output directory: %w", err)
	}
	root, err := os.OpenRoot(outputDir)
	if err != nil {
		return "", fmt.Errorf("open release output directory: %w", err)
	}
	err = publishOutput(root, name, body)
	if err != nil {
		return "", finishReleaseRoot(root, "release output directory", err)
	}
	return filepath.Join(outputDir, name), finishReleaseRoot(root, "release output directory", nil)
}

func publishOutput(root *os.Root, name string, body []byte) error {
	f, err := root.OpenFile(name+".partial", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return fmt.Errorf("create partial output for %q: %w", name, err)
	}
	n, writeErr := f.Write(body)
	if writeErr == nil && n != len(body) {
		writeErr = io.ErrShortWrite
	}
	syncErr := f.Sync()
	closeErr := f.Close()
	if err = errors.Join(writeErr, syncErr, closeErr); err != nil {
		return fmt.Errorf("finish partial release output %q: %w", name, errors.Join(err, root.Remove(name+".partial")))
	}
	if err = root.Rename(name+".partial", name); err != nil {
		return fmt.Errorf("publish release output %q: %w", name, errors.Join(err, root.Remove(name+".partial")))
	}
	return nil
}
