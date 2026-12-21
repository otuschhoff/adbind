package releasepkg

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func deliveryTargets() []string {
	return []string{targetWindowsAMD64, targetLinuxAMD64, targetLinuxARM64}
}

// DeliveryFiles is the exact publication/attestation allowlist. An empty target
// selects the complete release; target groups retain the legacy raw amd64 files.
func DeliveryFiles(version, target string) ([]string, error) {
	if err := ValidateVersion(version); err != nil {
		return nil, err
	}
	var names []string
	if target == "" || target == targetLinuxAMD64 {
		names = []string{binAdbind, binAdctl, "sbom.cdx.json"}
	}
	targets := deliveryTargets()
	if target != "" {
		if err := ValidateTarget(target); err != nil {
			return nil, err
		}
		targets = []string{target}
	}
	for _, target := range targets {
		names = append(names, "adbind-"+version+"-"+target+".zip")
	}
	return append(names, "SHA256SUMS"), nil
}

func inputLimit(name string) int64 {
	switch {
	case strings.HasSuffix(name, ".zip"):
		return maxArchiveBytes
	case name == binAdbind || name == binAdctl || name == binAdbindExe || name == binAdctlExe:
		return maxBinaryBytes
	case strings.HasPrefix(name, "sbom."):
		return maxSBOMBytes
	default:
		return maxOperatorBytes
	}
}

func checkDeliveryFiles(root *os.Root, names []string) error {
	for _, name := range names {
		info, err := root.Lstat(name)
		if err != nil {
			return fmt.Errorf("delivery %s: %w", name, err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 || info.Size() > inputLimit(name) {
			return fmt.Errorf("delivery %s must be a bounded nonempty regular file, not a link", name)
		}
	}
	return nil
}

func validateArchive(body []byte, version, target string, operator map[string][]byte, verify func([]byte, string, string) error) error {
	reader, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return fmt.Errorf("open delivery archive: %w", err)
	}
	payload, err := readDeliveryZIP(reader, target, operator)
	if err != nil {
		return err
	}
	for _, command := range [...]string{binAdbind, binAdctl} {
		if commandErr := validateArchivedCommand(payload, command, target, version, verify); commandErr != nil {
			return commandErr
		}
	}
	delete(payload, "manifest.json")
	delete(payload, "SHA256SUMS")
	canonical, err := archivePayload(payload, version, target, archiveNames(target))
	if err != nil {
		return err
	}
	// Rebuilding checks every digest, manifest field, entry order, permission and
	// timestamp, rather than accepting a self-consistent but noncanonical ZIP.
	if !bytes.Equal(body, canonical) {
		return errors.New("archive checksum, manifest or reproducibility mismatch")
	}
	return nil
}

func readDeliveryZIP(reader *zip.Reader, target string, operator map[string][]byte) (map[string][]byte, error) {
	allowed := map[string]bool{"manifest.json": true, "SHA256SUMS": true}
	for _, name := range archiveNames(target) {
		allowed[name] = true
	}
	if _, ok := operator["LICENSE"]; ok {
		allowed["LICENSE"] = true
	}
	if len(reader.File) != len(allowed) {
		return nil, errors.New("archive must contain exactly the required payload and metadata")
	}
	payload := make(map[string][]byte, len(allowed))
	for _, entry := range reader.File {
		_, duplicate := payload[entry.Name]
		if !allowed[entry.Name] || duplicate || !entry.Mode().IsRegular() {
			return nil, fmt.Errorf("unexpected, duplicate or nonregular archive entry %s", entry.Name)
		}
		content, readErr := readArchiveEntry(entry)
		if readErr != nil {
			return nil, readErr
		}
		payload[entry.Name] = content
	}
	for name, want := range operator {
		if !bytes.Equal(payload[name], want) {
			return nil, fmt.Errorf("archive operator document %s differs from canonical source", name)
		}
	}
	return payload, nil
}

func validateArchivedCommand(payload map[string][]byte, command, target, version string, verify func([]byte, string, string) error) error {
	name := command
	if target == targetWindowsAMD64 {
		name += ".exe"
	}
	if err := verify(payload[name], name, version); err != nil {
		return err
	}
	inventory := payload["sbom."+command+".cdx.json"]
	canonical, err := canonicalSBOM(inventory)
	if err != nil {
		return err
	}
	if !bytes.Equal(inventory, canonical) {
		return fmt.Errorf("%s inventory is not canonical", name)
	}
	if err := verifyInventory(inventory, payload[name], name, version); err != nil {
		return fmt.Errorf("%s inventory: %w", name, err)
	}
	return nil
}

func readArchiveEntry(entry *zip.File) ([]byte, error) {
	limit := inputLimit(entry.Name)
	if entry.UncompressedSize64 > math.MaxInt64 || int64(entry.UncompressedSize64) > limit {
		return nil, fmt.Errorf("archive entry %s exceeds input limit", entry.Name)
	}
	file, err := entry.Open()
	if err != nil {
		return nil, fmt.Errorf("open delivery archive entry %q: %w", entry.Name, err)
	}
	content, readErr := io.ReadAll(io.LimitReader(file, limit+1))
	closeErr := file.Close()
	if err := errors.Join(readErr, closeErr); err != nil {
		return nil, fmt.Errorf("%s: %w", entry.Name, err)
	}
	if int64(len(content)) > limit {
		return nil, fmt.Errorf("archive entry %s exceeds input limit", entry.Name)
	}
	return content, nil
}

func deliveryChecksums(appLogger *logging.Logger, sourceDir, artifactDir, version string) ([]byte, error) {
	names, err := DeliveryFiles(version, "")
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(artifactDir)
	if err != nil {
		return nil, fmt.Errorf("open artifacts for checksumming: %w", err)
	}
	body, err := checksumArtifacts(appLogger, root, names[:len(names)-1], sourceDir, version)
	return body, finishReleaseRoot(root, "artifacts for checksumming", err)
}

func checksumArtifacts(appLogger *logging.Logger, root *os.Root, names []string, sourceDir, version string) ([]byte, error) {
	if checkErr := checkDeliveryFiles(root, names); checkErr != nil {
		return nil, checkErr
	}
	source, err := os.OpenRoot(sourceDir)
	if err != nil {
		return nil, fmt.Errorf("open source for delivery validation: %w", err)
	}
	if supportErr := VerifyQuerySupport(sourceDir); supportErr != nil {
		return nil, finishReleaseRoot(source, "delivery validation source", supportErr)
	}
	windows, err := operatorFiles(source)
	if err != nil {
		return nil, finishReleaseRoot(source, "delivery validation source", err)
	}
	linux, err := linuxOperatorFiles(appLogger, source)
	if err = finishReleaseRoot(source, "delivery validation source", err); err != nil {
		return nil, err
	}
	var sums strings.Builder
	rawHashes := make(map[string][sha256.Size]byte)
	for _, name := range names {
		body, err := read(root, name, inputLimit(name))
		if err != nil {
			return nil, fmt.Errorf("delivery %s: %w", name, err)
		}
		switch name {
		case binAdbind, binAdctl:
			err = verifyLinuxExecutable(body, name, version, targetLinuxAMD64)
			rawHashes[name] = sha256.Sum256(body)
		case "sbom.cdx.json":
			err = verifyModuleInventory(body)
		default:
			err = validateDeliveryZIP(body, name, version, windows, linux, rawHashes)
		}
		if err != nil {
			return nil, fmt.Errorf("delivery %s: %w", name, err)
		}
		appendChecksum(&sums, name, digestHex(body))
	}
	return []byte(sums.String()), nil
}

func validateDeliveryZIP(body []byte, name, version string, windows, linux map[string][]byte, rawHashes map[string][sha256.Size]byte) error {
	for _, target := range deliveryTargets() {
		if name != "adbind-"+version+"-"+target+".zip" {
			continue
		}
		if target == targetWindowsAMD64 {
			return validateArchive(body, version, target, windows, verifyExecutable)
		}
		verify := func(body []byte, name, version string) error {
			if err := verifyLinuxExecutable(body, name, version, target); err != nil {
				return err
			}
			if target == targetLinuxAMD64 && sha256.Sum256(body) != rawHashes[name] {
				return fmt.Errorf("%s differs from the raw Linux amd64 executable", name)
			}
			return nil
		}
		return validateArchive(body, version, target, linux, verify)
	}
	return fmt.Errorf("unexpected release payload %s", name)
}

func verifyModuleInventory(body []byte) error {
	if _, err := canonicalSBOM(body); err != nil {
		return err
	}
	var inventory struct {
		Metadata struct {
			Component struct {
				Name string `json:"name"`
			} `json:"component"`
		} `json:"metadata"`
		Components []json.RawMessage `json:"components"`
	}
	if err := json.Unmarshal(body, &inventory); err != nil {
		return fmt.Errorf("decode module inventory: %w", err)
	}
	// Module versions describe the source revision, not -X main.version.
	if inventory.Metadata.Component.Name != "github.com/otuschhoff/adbind" || len(inventory.Components) == 0 {
		return errors.New("module inventory must identify adbind and its dependencies")
	}
	return nil
}

// FinalizeDelivery writes checksums only after validating all six payloads.
func FinalizeDelivery(appLogger *logging.Logger, sourceDir, artifactDir, version string) error {
	sums, err := deliveryChecksums(appLogger, sourceDir, artifactDir, version)
	if err != nil {
		return err
	}
	_, err = writeOutput(sums, artifactDir, "SHA256SUMS")
	return err
}

// VerifyDelivery revalidates the payload and exact checksum set without writes.
func VerifyDelivery(appLogger *logging.Logger, sourceDir, artifactDir, version string) error {
	names, err := DeliveryFiles(version, "")
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(artifactDir)
	if err != nil {
		return fmt.Errorf("open artifacts for delivery verification: %w", err)
	}
	return finishReleaseRoot(root, "delivery verification artifacts", verifyDelivery(appLogger, root, names, sourceDir, artifactDir, version))
}

func verifyDelivery(appLogger *logging.Logger, root *os.Root, names []string, sourceDir, artifactDir, version string) error {
	if checkErr := checkDeliveryFiles(root, names); checkErr != nil {
		return checkErr
	}
	want, err := deliveryChecksums(appLogger, sourceDir, artifactDir, version)
	if err != nil {
		return err
	}
	got, err := read(root, "SHA256SUMS", maxOperatorBytes)
	if err != nil {
		return fmt.Errorf("delivery SHA256SUMS: %w", err)
	}
	if !bytes.Equal(got, want) {
		return errors.New("delivery SHA256SUMS does not match the exact required payload")
	}
	return nil
}
