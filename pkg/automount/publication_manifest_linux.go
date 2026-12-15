//go:build linux

package automount

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"path"
	"slices"
	"strings"
)

func verifyManifestTransition(actual, expected [32]byte, pending *publicationJournal) error {
	if actual == expected {
		return nil
	}
	if pending == nil {
		return ErrOwnership
	}
	previous, err := digest(pending.Old)
	if err != nil {
		return err
	}
	next, err := digest(pending.New)
	if err != nil {
		return err
	}
	if actual != previous && actual != next {
		return ErrRecoveryRequired
	}
	return nil
}

func validateManifest(ctx context.Context, m Manifest) error {
	return validatePendingManifest(ctx, m, false)
}

func validatePendingManifest(ctx context.Context, m Manifest, pending bool) error {
	if m.Version != 1 {
		return ErrRecoveryRequired
	}
	if m.Serial == 0 {
		sum, _ := digest(m)
		empty, _ := digest(Manifest{Version: 1})
		if sum != empty {
			return ErrRecoveryRequired
		}
		return nil
	}
	if m.Hash == ([32]byte{}) || m.PolicyHash == ([32]byte{}) ||
		len(m.Files) != 2*len(m.Metadata) || len(m.Links) != len(m.Metadata) || len(m.Metadata) > MaxMountPairs || len(m.Credentials) > MaxMountPairs {
		return ErrRecoveryRequired
	}
	names := make(map[string]bool, len(m.Files))
	budget, err := validateManifestFiles(ctx, m.Files, names)
	if err != nil {
		return err
	}
	if err := validateManifestTargets(m, names, budget); err != nil {
		return err
	}
	if err := validateManifestIdentities(m, pending); err != nil {
		return err
	}
	g := &Generation{Files: m.Files, Links: m.Links}
	if generationHash(g, false) != m.Hash {
		return ErrRecoveryRequired
	}
	return nil
}

func validateManifestFiles(ctx context.Context, files []UnitFile, names map[string]bool) (int, error) {
	last := ""
	budget := 0
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("verify owned publication files: %w", err)
		}
		if file.Name <= last || file.Path != UnitDirectory+"/"+file.Name || file.Mode != modeFilePublic || len(file.Data) > MaxUnitBytes ||
			file.Hash != sha256.Sum256(file.Data) {
			return 0, ErrRecoveryRequired
		}
		if _, _, ok := unitTarget(file.Name); !ok {
			return 0, ErrRecoveryRequired
		}
		budget += len(file.Data) + len(file.Path) + 128
		if budget > MaxSnapshotBytes {
			return 0, ErrLimit
		}
		last = file.Name
		names[file.Name] = true
	}
	return budget, nil
}

func validateManifestTargets(m Manifest, names map[string]bool, budget int) error {
	targets := make(map[string]bool, len(m.Metadata))
	last := ""
	for _, meta := range m.Metadata {
		mount, auto, err := unitNames(meta.Where)
		if err != nil || meta.Where <= last || mount != meta.MountUnit || auto != meta.AutomountUnit || !names[mount] || !names[auto] {
			return ErrRecoveryRequired
		}
		if manifestHasAncestor(meta.Where, targets) {
			return ErrRecoveryRequired
		}
		targets[meta.Where] = true
		last = meta.Where
		budget += len(meta.Where) + len(meta.Source.MapDN) + len(meta.Source.EntryDN) + len(meta.Source.Key) + len(meta.MasterSource.MapDN) + len(meta.MasterSource.EntryDN) + len(meta.MasterSource.Key) + 256
		if budget > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	if err := validateManifestLinks(m.Links, names); err != nil {
		return err
	}
	return validateManifestCredentials(m.Credentials, budget)
}

func manifestHasAncestor(target string, targets map[string]bool) bool {
	for end := strings.LastIndexByte(target, '/'); end > 0; end = strings.LastIndexByte(target, '/') {
		target = target[:end]
		if targets[target] {
			return true
		}
	}
	return false
}

func validateManifestLinks(links []BootLink, names map[string]bool) error {
	last := ""
	for _, link := range links {
		name := path.Base(link.Path)
		if link.Path <= last || link.Path != UnitDirectory+"/"+WantsDirectory+"/"+name || !strings.HasSuffix(name, unitSuffixAutomount) ||
			!names[name] || link.Target != "../"+name {
			return ErrRecoveryRequired
		}
		last = link.Path
	}
	return nil
}

func validateManifestCredentials(credentials []string, budget int) error {
	last := ""
	for _, c := range credentials {
		if c <= last || !canonicalAbsolute(c) || !strings.HasPrefix(c, "/etc/adbind/mount-credentials/") {
			return ErrRecoveryRequired
		}
		last = c
		budget += len(c) + 32
		if budget > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	return nil
}

func validateManifestIdentities(m Manifest, pending bool) error {
	if len(m.Identities) != len(m.Files)+len(m.Links) {
		return ErrRecoveryRequired
	}
	paths := make(map[string]bool)
	for _, f := range m.Files {
		paths[f.Path] = true
	}
	for _, l := range m.Links {
		paths[l.Path] = true
	}
	last := ""
	for _, id := range m.Identities {
		if !paths[id.Path] || id.Path <= last || !pending && (id.Inode == 0 || id.Device == 0) || id.Inode == 0 && id.Device != 0 {
			return ErrRecoveryRequired
		}
		last = id.Path
	}
	return nil
}

func copyManifest(m Manifest) Manifest {
	m.Files = slices.Clone(m.Files)
	for i := range m.Files {
		m.Files[i].Data = bytes.Clone(m.Files[i].Data)
	}
	m.Links = slices.Clone(m.Links)
	m.Metadata = slices.Clone(m.Metadata)
	m.Credentials = slices.Clone(m.Credentials)
	m.Identities = slices.Clone(m.Identities)
	return m
}

func generationManifest(g *Generation, serial uint64, old Manifest) Manifest {
	m := copyManifest(Manifest{
		Version: 1, Serial: serial, Hash: g.Hash, CompilationHash: g.CompilationHash, SnapshotHash: g.SnapshotHash, SourceHash: g.SourceHash,
		PolicyHash: g.PolicyHash, Files: g.Files, Links: g.Links, Metadata: g.Metadata, Credentials: g.credentials,
	})
	oldIDs := identityMap(old)
	oldFiles := make(map[string][32]byte)
	oldLinks := make(map[string]string)
	for _, f := range old.Files {
		oldFiles[f.Path] = f.Hash
	}
	for _, l := range old.Links {
		oldLinks[l.Path] = l.Target
	}
	for _, f := range m.Files {
		id := ArtifactIdentity{Path: f.Path}
		if oldFiles[f.Path] == f.Hash {
			id = oldIDs[f.Path]
		}
		m.Identities = append(m.Identities, id)
	}
	for _, l := range m.Links {
		id := ArtifactIdentity{Path: l.Path}
		if oldLinks[l.Path] == l.Target {
			id = oldIDs[l.Path]
		}
		m.Identities = append(m.Identities, id)
	}
	slices.SortFunc(m.Identities, func(a, b ArtifactIdentity) int { return strings.Compare(a.Path, b.Path) })
	return m
}

func identityMap(m Manifest) map[string]ArtifactIdentity {
	result := make(map[string]ArtifactIdentity, len(m.Identities))
	for _, id := range m.Identities {
		result[id.Path] = id
	}
	return result
}

func changedUnitCount(old, next Manifest) int {
	files := make(map[string][32]byte, len(old.Files))
	for _, f := range old.Files {
		files[f.Name] = f.Hash
	}
	count := 0
	for _, f := range next.Files {
		if files[f.Name] != f.Hash {
			count++
		}
		delete(files, f.Name)
	}
	return count + len(files)
}

func changes(old, next Manifest) PublicationChanges {
	oldFiles, newFiles := make(map[string][32]byte), make(map[string][32]byte)
	for _, f := range old.Files {
		oldFiles[f.Name] = f.Hash
	}
	for _, f := range next.Files {
		newFiles[f.Name] = f.Hash
	}
	affected := make(map[string]bool)
	result := PublicationChanges{}
	for _, m := range append(slices.Clone(old.Metadata), next.Metadata...) {
		if oldFiles[m.MountUnit] != newFiles[m.MountUnit] || oldFiles[m.AutomountUnit] != newFiles[m.AutomountUnit] {
			affected[m.Where] = true
		}
	}
	for name := range oldFiles {
		if _, ok := newFiles[name]; !ok {
			result.RemovedUnits = append(result.RemovedUnits, name)
		}
	}
	for target := range affected {
		result.Targets = append(result.Targets, target)
	}
	slices.Sort(result.Targets)
	slices.Sort(result.RemovedUnits)
	result.Changed = len(affected) != 0
	return result
}
