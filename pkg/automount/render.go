package automount

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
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
		var err error
		bytes, err = hashMountOptions(h, m.Options, bytes)
		if err != nil {
			return [32]byte{}, err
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

func hashMountOptions(h hash.Hash, options []Option, size int) (int, error) {
	for _, option := range options {
		size += len(option.Name) + len(option.Value) + 64
		if size > MaxSnapshotBytes {
			return size, ErrLimit
		}
		writeHash(h, option.Name, option.Value, strconv.FormatBool(option.HasValue))
	}
	return size, nil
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
	if len(stem)+len(unitSuffixAutomount) > MaxUnitNameBytes {
		return "", "", ErrRepresentation
	}
	return stem + unitSuffixMount, stem + unitSuffixAutomount, nil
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
	if err := c.validateCompilationForRender(ctx, compiled); err != nil {
		return nil, err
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
		bytes, err = result.appendMountUnits(m, mountName, autoName, bytes)
		if err != nil {
			return nil, err
		}
		result.collectCredentials(m.Options, credentials)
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

func (c *Compiler) validateCompilationForRender(ctx context.Context, compiled *Compilation) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("begin rendering automount units: %w", err)
	}
	if c == nil || compiled == nil || compiled.compiler != c {
		return errors.New("rendering requires this compiler's validated compilation")
	}
	seal, err := compilationSeal(ctx, compiled)
	if err != nil {
		return err
	}
	if seal != compiled.seal {
		return errors.New("validated automount compilation was modified")
	}
	return nil
}

func renderMountData(m Mount) (string, string, error) {
	if len(m.What) >= 4096 {
		return "", "", ErrRepresentation
	}
	what, err := scalar(m.What)
	if err != nil {
		return "", "", err
	}
	where, err := scalar(m.Where)
	if err != nil {
		return "", "", err
	}
	options, err := mountOptions(m)
	if err != nil {
		return "", "", err
	}
	mountTimeout, err := unitDuration(m.MountTimeout)
	if err != nil {
		return "", "", err
	}
	idleTimeout, err := unitDuration(m.IdleTimeout)
	if err != nil {
		return "", "", err
	}
	mountData := "# Managed by adbind automount sync. Do not edit.\n[Unit]\nDescription=AD-managed filesystem\n\n[Mount]\nWhat=" + what +
		"\nWhere=" + where + "\nType=" + m.Type + "\nOptions=" + options + "\nTimeoutSec=" + mountTimeout + "\nDirectoryMode=0755\n"
	autoData := "# Managed by adbind automount sync. Do not edit.\n[Unit]\nDescription=AD-managed automount\n\n[Automount]\nWhere=" + where +
		"\nTimeoutIdleSec=" + idleTimeout + "\nDirectoryMode=0755\n\n[Install]\nWantedBy=multi-user.target\n"
	return mountData, autoData, nil
}

func (g *Generation) appendMountUnits(m Mount, mountName, autoName string, size int) (int, error) {
	mountData, autoData, err := renderMountData(m)
	if err != nil {
		return size, sourceFailure(m.Source.EntryDN, err)
	}
	for _, unit := range [2]struct{ name, data string }{{mountName, mountData}, {autoName, autoData}} {
		if len(unit.data) > MaxUnitBytes {
			return size, ErrLimit
		}
		size += len(unit.data) + 4*len(unit.name) + 4*len(UnitDirectory) + 256
		if size > MaxSnapshotBytes {
			return size, ErrLimit
		}
		data := []byte(unit.data)
		g.Files = append(g.Files, UnitFile{Name: unit.name, Path: UnitDirectory + "/" + unit.name, Data: data, Mode: modeFilePublic, Hash: sha256.Sum256(data)})
	}
	g.Links = append(g.Links, BootLink{UnitDirectory + "/" + WantsDirectory + "/" + autoName, "../" + autoName})
	g.Metadata = append(g.Metadata, UnitMetadata{m.Where, mountName, autoName, m.Source, m.MasterSource})
	return size, nil
}

func (g *Generation) collectCredentials(options []Option, seen map[string]bool) {
	for _, option := range options {
		if (option.Name == "credentials" || option.Name == "cred") && !seen[option.Value] {
			seen[option.Value] = true
			g.credentials = append(g.credentials, option.Value)
		}
	}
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
