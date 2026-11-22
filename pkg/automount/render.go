package automount

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/coreos/go-systemd/v22/unit"
)

// UnitDirectory and WantsDirectory identify the destinations for generated
// units and boot links. The size limits apply before publication.
const (
	UnitDirectory    = "/etc/systemd/system"
	WantsDirectory   = "multi-user.target.wants"
	MaxUnitNameBytes = 255
	MaxUnitBytes     = 512 * 1024
)

// ErrRepresentation indicates that a desired value cannot be encoded safely
// in a systemd unit or mount option.
var ErrRepresentation = errors.New("automount value cannot be represented safely by systemd or mount")

// UnitFile describes a desired unit's filename, absolute path, contents,
// permissions, and SHA-256 content digest.
type UnitFile struct {
	Name, Path string
	Data       []byte
	Mode       fs.FileMode
	Hash       [32]byte
}

// BootLink describes a desired symlink from the boot target's wants directory
// to an automount unit, using a relative target.
type BootLink struct {
	Path, Target string
}

// UnitMetadata associates a mount target and its unit pair with directory
// provenance kept in the private manifest rather than the unit files.
type UnitMetadata struct {
	Where, MountUnit, AutomountUnit string
	Source, MasterSource            Provenance
}

// Generation is a pure desired plan, not evidence of ownership or publication.
// Metadata belongs in the private manifest, never in unit descriptions.
type Generation struct {
	Files                                                       []UnitFile
	Links                                                       []BootLink
	Metadata                                                    []UnitMetadata
	Hash, CompilationHash, SnapshotHash, SourceHash, PolicyHash [32]byte
	credentials                                                 []string
	seal                                                        [32]byte
}

func compilationSeal(ctx context.Context, c *Compilation) ([32]byte, error) {
	if len(c.Mounts) > MaxMountPairs || len(c.Unreferenced) > MaxObjects {
		return [32]byte{}, ErrLimit
	}
	bytes := 0
	h := sha256.New()
	writeHash(h, "automount-compilation-seal-v1", string(c.Hash[:]), string(c.SnapshotHash[:]), string(c.SourceHash[:]), strconv.Itoa(len(c.Mounts)))
	for _, m := range c.Mounts {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, fmt.Errorf("hash compiled automount mounts: %w", err)
		}
		bytes += len(m.Where) + len(m.What) + len(m.Type) + len(m.Source.MapDN) + len(m.Source.EntryDN) + len(m.Source.Key) +
			len(m.MasterSource.MapDN) + len(m.MasterSource.EntryDN) + len(m.MasterSource.Key) + 256
		if len(m.Options) > 2*maxOptions || bytes > MaxSnapshotBytes {
			return [32]byte{}, ErrLimit
		}
		writeHash(h, m.Where, m.What, m.Type, strconv.FormatInt(int64(m.IdleTimeout), 10), strconv.FormatInt(int64(m.MountTimeout), 10), strconv.Itoa(len(m.Options)),
			m.Source.MapDN, m.Source.EntryDN, m.Source.Key, m.MasterSource.MapDN, m.MasterSource.EntryDN, m.MasterSource.Key)
		for _, o := range m.Options {
			bytes += len(o.Name) + len(o.Value) + 64
			if bytes > MaxSnapshotBytes {
				return [32]byte{}, ErrLimit
			}
			writeHash(h, o.Name, o.Value, strconv.FormatBool(o.HasValue))
		}
	}
	writeHash(h, strconv.Itoa(len(c.Unreferenced)))
	for _, name := range c.Unreferenced {
		bytes += len(name) + 16
		if bytes > MaxSnapshotBytes {
			return [32]byte{}, ErrLimit
		}
		writeHash(h, name)
	}
	return [32]byte(h.Sum(nil)), ctx.Err()
}

// scalar encodes specifiers, not shell or C quoting. These directives accept
// raw scalar strings; quoting/doubling backslashes would change their values.
func scalar(value string) (string, error) {
	if !text(value, MaxValueBytes, false) || strings.TrimSpace(value) != value || strings.HasSuffix(value, `\`) {
		return "", ErrRepresentation
	}
	return strings.ReplaceAll(value, "%", "%%"), nil
}

func unitNames(where string) (string, string, error) {
	if !canonicalAbsolute(where) {
		return "", "", ErrPolicy
	}
	stem := unit.UnitNamePathEscape(where)
	if len(stem)+len(".automount") > MaxUnitNameBytes {
		return "", "", ErrRepresentation
	}
	return stem + ".mount", stem + ".automount", nil
}

func unitDuration(value time.Duration) (string, error) {
	if value < 0 || value%time.Microsecond != 0 {
		return "", ErrRepresentation
	}
	if value%time.Second == 0 {
		return strconv.FormatInt(int64(value/time.Second), 10) + "s", nil
	}
	return strconv.FormatInt(int64(value/time.Microsecond), 10) + "us", nil
}

func mountOptions(m Mount) (string, error) {
	var result strings.Builder
	for i, o := range m.Options {
		if i > 0 {
			result.WriteByte(',')
		}
		result.WriteString(o.Name)
		if !o.HasValue {
			continue
		}
		value := o.Value
		// libmount uses double quotes for comma-valued SELinux contexts.
		// Filesystem helpers (notably mount.cifs) do not share this grammar.
		if strings.ContainsAny(value, "\"\\") {
			return "", ErrRepresentation
		}
		if strings.Contains(value, ",") {
			if !containsOption(m.Type, "ext4", "xfs", "btrfs", "iso9660") ||
				!containsOption(o.Name, "context", "fscontext", "defcontext", "rootcontext") {
				return "", ErrRepresentation
			}
			value = `"` + value + `"`
		}
		result.WriteByte('=')
		result.WriteString(value)
	}
	if result.Len() == 0 {
		return "", nil
	}
	return scalar(result.String())
}

// Render accepts only an unchanged compilation from this frozen compiler.
// It neither traverses targets nor reopens credential files nor contacts systemd.
func (c *Compiler) Render(ctx context.Context, compiled *Compilation) (*Generation, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("begin rendering automount units: %w", err)
	}
	if c == nil || compiled == nil || compiled.compiler != c {
		return nil, errors.New("rendering requires this compiler's validated compilation")
	}
	seal, err := compilationSeal(ctx, compiled)
	if err != nil {
		return nil, err
	}
	if seal != compiled.seal {
		return nil, errors.New("validated automount compilation was modified")
	}
	result := &Generation{CompilationHash: compiled.Hash, SnapshotHash: compiled.SnapshotHash, SourceHash: compiled.SourceHash, PolicyHash: c.policyHash}
	credentials := make(map[string]bool)
	bytes := 0
	names := make(map[string]bool)
	for _, m := range compiled.Mounts {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("render compiled automount mount: %w", err)
		}
		bytes += len(m.Where) + len(m.Source.MapDN) + len(m.Source.EntryDN) + len(m.Source.Key) +
			len(m.MasterSource.MapDN) + len(m.MasterSource.EntryDN) + len(m.MasterSource.Key) + 256
		mountName, autoName, err := unitNames(m.Where)
		if err != nil {
			return nil, sourceFailure(m.Source.EntryDN, err)
		}
		if names[mountName] || names[autoName] {
			return nil, sourceFailure(m.Source.EntryDN, ErrConflict)
		}
		names[mountName], names[autoName] = true, true
		if len(m.What) >= 4096 {
			return nil, sourceFailure(m.Source.EntryDN, ErrRepresentation)
		}
		what, err := scalar(m.What)
		if err != nil {
			return nil, sourceFailure(m.Source.EntryDN, err)
		}
		where, err := scalar(m.Where)
		if err != nil {
			return nil, sourceFailure(m.Source.EntryDN, err)
		}
		options, err := mountOptions(m)
		if err != nil {
			return nil, sourceFailure(m.Source.EntryDN, err)
		}
		mountTimeout, err := unitDuration(m.MountTimeout)
		if err != nil {
			return nil, sourceFailure(m.Source.EntryDN, err)
		}
		idleTimeout, err := unitDuration(m.IdleTimeout)
		if err != nil {
			return nil, sourceFailure(m.Source.EntryDN, err)
		}
		mountData := "# Managed by adbind automount sync. Do not edit.\n[Unit]\nDescription=AD-managed filesystem\n\n[Mount]\nWhat=" + what +
			"\nWhere=" + where + "\nType=" + m.Type + "\nOptions=" + options + "\nTimeoutSec=" + mountTimeout + "\nDirectoryMode=0755\n"
		autoData := "# Managed by adbind automount sync. Do not edit.\n[Unit]\nDescription=AD-managed automount\n\n[Automount]\nWhere=" + where +
			"\nTimeoutIdleSec=" + idleTimeout + "\nDirectoryMode=0755\n\n[Install]\nWantedBy=multi-user.target\n"
		for i, data := range []string{mountData, autoData} {
			name := mountName
			if i == 1 {
				name = autoName
			}
			if len(data) > MaxUnitBytes {
				return nil, ErrLimit
			}
			bytes += len(data) + 4*len(name) + 4*len(UnitDirectory) + 256
			if bytes > MaxSnapshotBytes {
				return nil, ErrLimit
			}
			result.Files = append(result.Files, UnitFile{Name: name, Path: UnitDirectory + "/" + name, Data: []byte(data), Mode: 0o644, Hash: sha256.Sum256([]byte(data))})
		}
		result.Links = append(result.Links, BootLink{UnitDirectory + "/" + WantsDirectory + "/" + autoName, "../" + autoName})
		result.Metadata = append(result.Metadata, UnitMetadata{m.Where, mountName, autoName, m.Source, m.MasterSource})
		for _, o := range m.Options {
			if (o.Name == "credentials" || o.Name == "cred") && !credentials[o.Value] {
				credentials[o.Value] = true
				result.credentials = append(result.credentials, o.Value)
			}
		}
	}
	slices.SortFunc(result.Files, func(a, b UnitFile) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(result.Links, func(a, b BootLink) int { return strings.Compare(a.Path, b.Path) })
	slices.Sort(result.credentials)
	result.Hash = generationHash(result, false)
	result.seal = generationHash(result, true)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("finish rendering automount units: %w", err)
	}
	return result, nil
}

func validateGeneration(ctx context.Context, g *Generation) error {
	if g == nil || len(g.Files) > 2*MaxMountPairs || len(g.Metadata) > MaxMountPairs || len(g.Links) > MaxMountPairs || len(g.credentials) > MaxMountPairs {
		return ErrLimit
	}
	bytes := 0
	for _, f := range g.Files {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("validate rendered automount files: %w", err)
		}
		bytes += len(f.Name) + len(f.Path) + len(f.Data) + 128
		if len(f.Data) > MaxUnitBytes || bytes > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	for _, l := range g.Links {
		bytes += len(l.Path) + len(l.Target) + 64
		if bytes > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	for _, m := range g.Metadata {
		bytes += len(m.Where) + len(m.MountUnit) + len(m.AutomountUnit) + len(m.Source.MapDN) + len(m.Source.EntryDN) + len(m.Source.Key) +
			len(m.MasterSource.MapDN) + len(m.MasterSource.EntryDN) + len(m.MasterSource.Key) + 256
		if bytes > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	for _, c := range g.credentials {
		bytes += len(c) + 32
		if bytes > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	if g.seal == ([32]byte{}) || generationHash(g, true) != g.seal {
		return errors.New("rendered automount generation was modified")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish validating rendered generation: %w", err)
	}
	return nil
}

func generationHash(g *Generation, private bool) [32]byte {
	h := sha256.New()
	writeHash(h, "automount-generation-v1", strconv.Itoa(len(g.Files)), strconv.Itoa(len(g.Links)))
	for _, f := range g.Files {
		writeHash(h, f.Name, f.Path, string(f.Data), strconv.FormatUint(uint64(f.Mode), 10), string(f.Hash[:]))
	}
	for _, link := range g.Links {
		writeHash(h, link.Path, link.Target)
	}
	if private {
		writeHash(h, string(g.Hash[:]), string(g.CompilationHash[:]), string(g.SnapshotHash[:]), string(g.SourceHash[:]), string(g.PolicyHash[:]), strconv.Itoa(len(g.Metadata)))
		for _, m := range g.Metadata {
			writeHash(h, m.Where, m.MountUnit, m.AutomountUnit, m.Source.MapDN, m.Source.EntryDN, m.Source.Key, m.MasterSource.MapDN, m.MasterSource.EntryDN, m.MasterSource.Key)
		}
		writeHash(h, strconv.Itoa(len(g.credentials)))
		writeHash(h, g.credentials...)
	}
	return [32]byte(h.Sum(nil))
}
