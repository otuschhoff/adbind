package releasepkg

import (
	"bytes"
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"maps"
	"os"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func linuxArtifacts() []string {
	return []string{binAdbind, binAdctl, "sbom.adbind.cdx.json", "sbom.adctl.cdx.json"}
}

func linuxDocuments() []string {
	return []string{
		"DEPLOYMENT_GUIDE.md", "LOGGING.md", "LOGGING_QUICK_REFERENCE.md", "README.md",
		"REFACTORING.md", "LINUX_QUERY_PROTOCOL_DESIGN.md", QuerySupportFile, "linux-proxy.yaml.example", "deploy/adbind-shared.service",
	}
}

const linuxPackageReadme = `adbind Linux release

Read DEPLOYMENT_GUIDE.md before use; REFACTORING.md summarizes implementation
decisions and outstanding qualification.
linux-proxy.yaml.example enables winbind and independently opts into LDAP.
Normal defaults remain winbind enabled and LDAP disabled. For unprivileged
foreground operation disable winbind/DNS/Kerberos and use LDAP on a high port
with a private absolute state directory; no installation is performed.

Provision private machine keys and matching root-controlled join metadata
separately. Alternative computer names never change the physical DNS hostname.
The archive contains no keytab, actual configuration, certificates, private
keys or credentials. Example paths are fixed deployment placeholders only.
Never copy live credentials into a release staging directory.

deploy/adbind-shared.service is an operator-installed hardened example, not an
installer. Create/approve its runtime identity and narrowly scoped private file
access first. It does not join AD or change NSS/PAM, DNS, firewall or trust.
Read the guide for explicit risk acknowledgments, certificate trust/export,
reload/rollback boundaries, partial-join recovery and certification prerequisites.

manifest.json records target/version and payload hashes; SHA256SUMS additionally
covers the manifest. SBOMs are bound to each packaged executable. Validate the
external release checksum/provenance before executing anything.
Clean packaging and cross-builds are not live AD/native service certification.
`

func safeLinuxExample(appLogger *logging.Logger, body []byte) error {
	if err := safeExampleWithKeytab(body, "/var/lib/adbind-credentials/machine.keytab"); err != nil {
		return err
	}
	cfg, err := config.ParseOfflineConfigPlan(appLogger, body)
	if err != nil {
		return fmt.Errorf("parse packaged Linux example: %w", err)
	}
	if _, err = cfg.EffectiveLinuxSettings(); err != nil {
		return fmt.Errorf("validate packaged Linux settings: %w", err)
	}
	return nil
}

// ValidateTarget accepts the supported Windows and Linux release target names.
func ValidateTarget(target string) error {
	if target != targetWindowsAMD64 && target != targetLinuxAMD64 && target != targetLinuxARM64 {
		return errors.New("package target must be windows-amd64, linux-amd64 or linux-arm64")
	}
	return nil
}

func verifyLinuxExecutable(body []byte, name, version, target string) error {
	image, err := elf.NewFile(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	// NewFile parses the in-memory reader; unlike elf.Open, it owns no file.
	machine := elf.EM_X86_64
	if target == targetLinuxARM64 {
		machine = elf.EM_AARCH64
	}
	if image.Class != elf.ELFCLASS64 || image.Machine != machine {
		return fmt.Errorf("%s does not match %s ELF architecture", name, target)
	}
	info, err := buildinfo.Read(bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("read ELF build information: %w", err)
	}
	settings := make(map[string]string)
	for _, setting := range info.Settings {
		settings[setting.Key] = setting.Value
	}
	if settings["GOOS"] != "linux" || "linux-"+settings["GOARCH"] != target {
		return fmt.Errorf("%s has unexpected Go target", name)
	}
	if info.Path != "github.com/otuschhoff/adbind/cmd/"+name {
		return fmt.Errorf("%s does not contain the expected command", name)
	}
	return verifyELFLinkedVersion(image, version)
}

func verifyELFLinkedVersion(image *elf.File, version string) error {
	symbols, err := image.Symbols()
	if err != nil {
		return fmt.Errorf("linked version symbols unavailable: %w", err)
	}
	for _, symbol := range symbols {
		if symbol.Name != "main.version" || int(symbol.Section) >= len(image.Sections) {
			continue
		}
		section := image.Sections[symbol.Section]
		data, err := section.Data()
		if err != nil {
			return fmt.Errorf("read ELF version symbol section: %w", err)
		}
		if symbol.Value < section.Addr {
			break
		}
		offset := symbol.Value - section.Addr
		if offset > uint64(len(data)) || uint64(len(data))-offset < stringHeaderSize {
			break
		}
		address := image.ByteOrder.Uint64(data[offset:])
		length := image.ByteOrder.Uint64(data[offset+stringLenOffset:])
		if length != uint64(len(version)) {
			break
		}
		return verifyELFVersionString(image.Sections, address, version)
	}
	return errors.New("linked main.version does not match requested release version")
}

func verifyELFVersionString(sections []*elf.Section, address uint64, version string) error {
	length := uint64(len(version))
	for _, section := range sections {
		if address < section.Addr || address-section.Addr > section.Size {
			continue
		}
		data, err := section.Data()
		if err != nil {
			return fmt.Errorf("read linked ELF version string: %w", err)
		}
		offset := address - section.Addr
		if offset <= uint64(len(data)) && length <= uint64(len(data))-offset &&
			string(data[offset:offset+length]) == version {
			return nil
		}
	}
	return errors.New("linked main.version does not match requested release version")
}

func linuxOperatorFiles(appLogger *logging.Logger, source *os.Root) (map[string][]byte, error) {
	files := map[string][]byte{readmeFile: []byte(linuxPackageReadme)}
	for _, name := range linuxDocuments() {
		body, err := read(source, name, maxOperatorBytes)
		if err != nil {
			return nil, err
		}
		switch name {
		case "linux-proxy.yaml.example":
			err = safeLinuxExample(appLogger, body)
		case QuerySupportFile:
			err = validateQuerySupport(body)
		default:
			err = safeText(body)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		files[name] = body
	}
	if _, licenseStatErr := source.Lstat("LICENSE"); licenseStatErr == nil {
		body, readErr := read(source, "LICENSE", maxOperatorBytes)
		if readErr != nil {
			return nil, readErr
		}
		if textErr := safeText(body); textErr != nil {
			return nil, textErr
		}
		files["LICENSE"] = body
	} else if !errors.Is(licenseStatErr, os.ErrNotExist) {
		return nil, fmt.Errorf("inspect optional Linux release license: %w", licenseStatErr)
	}
	return files, nil
}

// CollectLinux validates and gathers Linux executables, SBOMs, and operator documents.
func CollectLinux(appLogger *logging.Logger, sourceDir, artifactDir, version, target string) (map[string][]byte, error) {
	if err := ValidateVersion(version); err != nil {
		return nil, err
	}
	if err := ValidateTarget(target); err != nil || target == targetWindowsAMD64 {
		return nil, errors.New("collection requires linux-amd64 or linux-arm64")
	}
	files, err := collectArtifacts(artifactDir, linuxArtifacts(), version, "", func(body []byte, name, version string) error {
		return verifyLinuxExecutable(body, name, version, target)
	})
	if err != nil {
		return nil, err
	}
	source, err := os.OpenRoot(sourceDir)
	if err != nil {
		return nil, fmt.Errorf("open Linux release source: %w", err)
	}
	if supportErr := VerifyQuerySupport(sourceDir); supportErr != nil {
		return nil, finishReleaseRoot(source, "Linux release source", supportErr)
	}
	operator, err := linuxOperatorFiles(appLogger, source)
	if err = finishReleaseRoot(source, "Linux release source", err); err != nil {
		return nil, err
	}
	maps.Copy(files, operator)
	return files, nil
}

func archiveLinux(files map[string][]byte, version, target string) ([]byte, error) {
	if err := ValidateTarget(target); err != nil || target == "windows-amd64" {
		return nil, errors.New("archive requires linux-amd64 or linux-arm64")
	}
	return archivePayload(files, version, target, archiveNames(target))
}

// BuildLinux collects, manifests, and writes a reproducible Linux release archive.
func BuildLinux(appLogger *logging.Logger, sourceDir, artifactDir, outputDir, version, target string) (string, error) {
	files, err := CollectLinux(appLogger, sourceDir, artifactDir, version, target)
	if err != nil {
		return "", err
	}
	body, err := archiveLinux(files, version, target)
	if err != nil {
		return "", err
	}
	return writeOutput(body, outputDir, "adbind-"+version+"-"+target+".zip")
}
