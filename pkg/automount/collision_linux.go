//go:build linux

package automount

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/coreos/go-systemd/v22/unit"
	"golang.org/x/sys/unix"
)

// Decode independently: go-systemd's unescape helper uses signed 8-bit parsing
// and cannot decode UTF-8 bytes above 127. Round-trip validation rejects aliases.
func unitTarget(name string) (string, string, bool) {
	if len(name) > MaxUnitNameBytes {
		return "", "", false
	}
	var kind string
	switch {
	case strings.HasSuffix(name, unitSuffixAutomount):
		kind = unitSuffixAutomount
	case strings.HasSuffix(name, unitSuffixMount):
		kind = unitSuffixMount
	default:
		return "", "", false
	}
	stem := strings.TrimSuffix(name, kind)
	target, ok := decodeUnitStem(stem)
	if !ok || (target != "/" && !canonicalAbsolute(target)) || unit.UnitNamePathEscape(target) != stem {
		return "", "", false
	}
	return target, kind, true
}

func decodeUnitStem(stem string) (string, bool) {
	if stem == "-" {
		return "/", true
	}
	var decoded strings.Builder
	decoded.WriteByte('/')
	for i := 0; i < len(stem); i++ {
		switch stem[i] {
		case '-':
			decoded.WriteByte('/')
		case '\\':
			if i+3 >= len(stem) || stem[i+1] != 'x' {
				return "", false
			}
			n, err := strconv.ParseUint(stem[i+2:i+4], 16, 8)
			if err != nil {
				return "", false
			}
			decoded.WriteByte(byte(n))
			i += 3
		default:
			decoded.WriteByte(stem[i])
		}
	}
	return decoded.String(), true
}

func overlapsTargets(target string, targets []string) bool {
	if target == "/" {
		return len(targets) != 0
	}
	i, _ := slices.BinarySearch(targets, target+"/")
	if i < len(targets) && strings.HasPrefix(targets[i], target+"/") {
		return true
	}
	return hasTargetAncestor(target, targets)
}

func hasTargetAncestor(target string, targets []string) bool {
	for parent := target; ; {
		if _, found := slices.BinarySearch(targets, parent); found {
			return true
		}
		end := strings.LastIndexByte(parent, '/')
		if end <= 0 {
			return false
		}
		parent = parent[:end]
	}
}

func dropInDirectories(name string) []string {
	_, kind, _ := unitTarget(name)
	stem := strings.TrimSuffix(name, kind)
	result := []string{strings.TrimPrefix(kind, ".") + ".d", name + ".d"}
	for i := 0; i < len(stem); i++ {
		if stem[i] == '-' {
			result = append(result, stem[:i+1]+kind+".d")
		}
	}
	return result
}

func collision(what string) error {
	return fmt.Errorf("%w: %s", ErrConflict, what)
}

// Check rejects conflicting host units, paths, and mount state. It permits
// existing publication artifacts only when they match verified ownership.
func (c *CollisionChecker) Check(ctx context.Context, desired *Generation, owned Ownership) error {
	return c.check(ctx, desired, owned, nil)
}

func (c *CollisionChecker) check(ctx context.Context, desired *Generation, owned Ownership, retiring map[string]bool) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("begin automount collision check: %w", err)
	}
	if c == nil || c.Systemd == nil {
		return errors.New("collision checking requires a read-only systemd boundary")
	}
	if err := validateGeneration(ctx, desired); err != nil {
		return err
	}
	directory := c.UnitDirectory
	if directory == "" {
		directory = UnitDirectory
	}
	if !canonicalAbsolute(directory) {
		return errors.New("unit inspection directory must be canonical and absolute")
	}
	if err := validateCollisionOwnership(directory, owned); err != nil {
		return err
	}
	scope, err := newCollisionScope(ctx, directory, desired, owned, retiring)
	if err != nil {
		return err
	}
	view, err := c.Systemd.Inspect(ctx)
	if err != nil {
		return &operationError{"inspect systemd manager", err}
	}
	if err := scope.inspectInventory(ctx, view); err != nil {
		return err
	}
	if err := scope.inspectLoadPaths(ctx, view); err != nil {
		return err
	}
	return inspectCollisionBootLinks(ctx, directory, desired.Links, owned)
}

func validateCollisionOwnership(directory string, owned Ownership) error {
	if len(owned.Files) > 2*MaxMountPairs || len(owned.Links) > MaxMountPairs {
		return ErrLimit
	}
	for file, hash := range owned.Files {
		_, _, valid := unitTarget(path.Base(file))
		if !canonicalAbsolute(file) || path.Dir(file) != directory || !valid || hash == ([32]byte{}) {
			return errors.New("invalid private file ownership claim")
		}
	}
	for link, target := range owned.Links {
		_, kind, valid := unitTarget(path.Base(link))
		if !canonicalAbsolute(link) || path.Dir(link) != directory+"/"+WantsDirectory || !valid || kind != unitSuffixAutomount || target != "../"+path.Base(link) {
			return errors.New("invalid private boot-link ownership claim")
		}
	}
	return nil
}

type collisionScope struct {
	directory      string
	owned          Ownership
	targets        []string
	names, dropins map[string]bool
	budget         int
}

func newCollisionScope(ctx context.Context, directory string, desired *Generation, owned Ownership, retiring map[string]bool) (*collisionScope, error) {
	scope := &collisionScope{
		directory: directory,
		owned:     owned,
		targets:   make([]string, 0, len(desired.Metadata)),
		names:     make(map[string]bool, len(desired.Files)),
		dropins:   make(map[string]bool),
	}
	for _, m := range desired.Metadata {
		scope.targets = append(scope.targets, m.Where)
	}
	slices.Sort(scope.targets)
	if len(retiring) > 2*MaxMountPairs {
		return nil, ErrLimit
	}
	for name := range retiring {
		if _, _, valid := unitTarget(name); !valid {
			return nil, ErrOwnership
		}
		if _, ownedClaim := owned.Files[directory+"/"+name]; !ownedClaim {
			return nil, ErrOwnership
		}
		if err := scope.addUnit(name); err != nil {
			return nil, err
		}
	}
	for _, file := range desired.Files {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("check generated unit collisions: %w", err)
		}
		if err := scope.addUnit(file.Name); err != nil {
			return nil, err
		}
	}
	return scope, nil
}

const (
	collisionUnitOverhead   = 64
	collisionPathOverhead   = 16
	collisionLoadedOverhead = 128
)

func (s *collisionScope) addUnit(name string) error {
	s.names[name] = true
	s.budget += len(name) + collisionUnitOverhead
	for _, d := range dropInDirectories(name) {
		if !s.dropins[d] {
			s.budget += len(d) + collisionUnitOverhead
			s.dropins[d] = true
		}
	}
	if s.budget > MaxSnapshotBytes {
		return ErrLimit
	}
	return nil
}

func (s *collisionScope) inspectInventory(ctx context.Context, view *SystemdView) error {
	if view == nil || len(view.UnitPaths) == 0 {
		return errors.New("systemd inspection returned no load-path inventory")
	}
	if len(view.UnitPaths) > MaxUnitPaths || len(view.Units) > MaxInspectionUnits {
		return ErrLimit
	}
	for _, p := range view.UnitPaths {
		if !canonicalAbsolute(p) {
			return errors.New("systemd returned a noncanonical unit load path")
		}
		s.budget += len(p) + collisionPathOverhead
		if s.budget > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	seen := make(map[string]bool, len(view.Units))
	for _, u := range view.Units {
		if contextErr := ctx.Err(); contextErr != nil {
			return fmt.Errorf("check loaded unit collisions: %w", contextErr)
		}
		if err := s.inspectLoadedUnit(u, seen, view.UnitPaths); err != nil {
			return err
		}
	}
	return nil
}

func (s *collisionScope) inspectLoadedUnit(u SystemdUnit, seen map[string]bool, paths []string) error {
	s.budget += len(u.Name) + len(u.Where) + len(u.LoadState) + len(u.FragmentPath) + collisionLoadedOverhead
	if len(u.DropInPaths) > MaxInspectionEntries {
		return ErrLimit
	}
	for _, d := range u.DropInPaths {
		s.budget += len(d) + collisionPathOverhead
	}
	if s.budget > MaxSnapshotBytes {
		return ErrLimit
	}
	target, kind, valid := unitTarget(u.Name)
	if !valid || seen[u.Name] || u.Where != "" && u.Where != target || u.LoadState == unitLoadLoaded && u.Where == "" ||
		!containsOption(u.LoadState, unitLoadLoaded, unitLoadNotFound, "masked", "error", "bad-setting", "stub", "merged") {
		return errors.New("inconsistent systemd unit inventory")
	}
	seen[u.Name] = true
	if u.LoadState == unitLoadNotFound && u.Where == "" && u.FragmentPath == "" && len(u.DropInPaths) == 0 {
		return nil
	}
	if err := s.checkEffectiveUnit(u, target, kind); err != nil {
		return err
	}
	// Do not traverse load paths covered by a systemd automount.
	if kind == unitSuffixAutomount && slices.ContainsFunc(paths, func(p string) bool { return target == "/" || within(p, target) }) {
		return collision("unit load path traverses an existing automount")
	}
	return nil
}

func (s *collisionScope) checkEffectiveUnit(u SystemdUnit, target, kind string) error {
	related := s.names[u.Name] || kind == unitSuffixAutomount && overlapsTargets(target, s.targets) ||
		kind == unitSuffixMount && hasTargetAncestor(target, s.targets)
	if !related {
		return nil
	}
	expected := s.directory + "/" + u.Name
	if !s.names[u.Name] || u.LoadState != unitLoadLoaded || u.FragmentPath != expected || len(u.DropInPaths) != 0 {
		return collision("effective unit, mask, drop-in or nested automount")
	}
	if _, ok := s.owned.Files[expected]; !ok {
		return collision("effective unit has no private ownership evidence")
	}
	return nil
}

func (s *collisionScope) inspectLoadPaths(ctx context.Context, view *SystemdView) error {
	paths := slices.Clone(view.UnitPaths)
	paths = append(paths, s.directory)
	slices.Sort(paths)
	paths = slices.Compact(paths)
	verified := make(map[string]bool)
	entries := 0
	for _, p := range paths {
		if pathContextErr := ctx.Err(); pathContextErr != nil {
			return fmt.Errorf("inspect systemd unit paths: %w", pathContextErr)
		}
		if !canonicalAbsolute(p) {
			return errors.New("systemd returned a noncanonical unit load path")
		}
		dir, inspectionDirectoryErr := inspectionDirectory(p)
		if errors.Is(inspectionDirectoryErr, errMissingInspectionDirectory) {
			continue
		}
		if inspectionDirectoryErr != nil {
			return &operationError{"open systemd unit load path", inspectionDirectoryErr}
		}
		inspectionDirectoryErr = inspectDirectory(ctx, dir, p, s.names, s.targets, s.dropins, s.owned, verified, &entries, &s.budget)
		inspectionDirectoryErr = errors.Join(inspectionDirectoryErr, dir.Close())
		if inspectionDirectoryErr != nil {
			return &operationError{"inspect systemd unit load path", inspectionDirectoryErr}
		}
	}
	for _, u := range view.Units {
		if s.names[u.Name] && u.FragmentPath != "" && !verified[u.FragmentPath] {
			return collision("effective owned fragment is absent from the inspected filesystem")
		}
	}
	return nil
}

func inspectCollisionBootLinks(ctx context.Context, directory string, links []BootLink, owned Ownership) error {
	wants, err := inspectionDirectory(directory + "/" + WantsDirectory)
	if errors.Is(err, errMissingInspectionDirectory) {
		if contextErr := ctx.Err(); contextErr != nil {
			return fmt.Errorf("finish checking systemd boot links: %w", contextErr)
		}
		return nil
	}
	if err != nil {
		return &operationError{"open systemd boot-link directory", err}
	}
	err = inspectLinks(ctx, wants, directory, links, owned)
	return errors.Join(err, wants.Close(), ctx.Err())
}

func inspectDirectory(ctx context.Context, dir *os.File, directory string, names map[string]bool, targets []string, dropins map[string]bool, owned Ownership, verified map[string]bool, count, budget *int) error {
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("scan systemd unit directory: %w", err)
		}
		entries, err := dir.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return &operationError{"list systemd unit directory", err}
		}
		if entriesErr := inspectUnitEntries(ctx, dir, directory, entries, names, targets, dropins, owned, verified, count, budget); entriesErr != nil {
			return entriesErr
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func inspectUnitEntries(ctx context.Context, dir *os.File, directory string, entries []os.DirEntry, names map[string]bool, targets []string, dropins map[string]bool, owned Ownership, verified map[string]bool, count, budget *int) error {
	for _, entry := range entries {
		*count++
		if *count > MaxInspectionEntries {
			return ErrLimit
		}
		name := entry.Name()
		if err := inspectConflictingUnit(ctx, dir, directory, name, names[name], targets, owned, verified, budget); err != nil {
			return err
		}
		if dropins[name] {
			if err := inspectDropInDirectory(ctx, dir, name, count); err != nil {
				return err
			}
		}
	}
	return nil
}

func inspectConflictingUnit(ctx context.Context, dir *os.File, directory, name string, desired bool, targets []string, owned Ownership, verified map[string]bool, budget *int) error {
	target, kind, valid := unitTarget(name)
	related := desired || valid && (kind == unitSuffixAutomount && overlapsTargets(target, targets) ||
		kind == unitSuffixMount && hasTargetAncestor(target, targets))
	if !related {
		return nil
	}
	file := directory + "/" + name
	hash, ok := owned.Files[file]
	if !ok || !desired {
		return collision("unowned unit or ancestor/descendant automount in the load path")
	}
	if err := inspectOwnedFile(ctx, dir, name, hash, budget); err != nil {
		return err
	}
	verified[file] = true
	return nil
}

func inspectDropInDirectory(ctx context.Context, parent *os.File, name string, count *int) error {
	dir, err := inspectionChildDirectory(parent, name)
	if err != nil {
		return err
	}
	err = inspectDropIns(ctx, dir, count)
	return errors.Join(err, dir.Close())
}

func inspectDropIns(ctx context.Context, dir *os.File, count *int) error {
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("scan systemd wants directory: %w", err)
		}
		entries, err := dir.ReadDir(128)
		if err != nil && !errors.Is(err, io.EOF) {
			return &operationError{"list systemd drop-ins", err}
		}
		if checkErr := checkDropInEntries(entries, count); checkErr != nil {
			return checkErr
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
	}
}

func checkDropInEntries(entries []os.DirEntry, count *int) error {
	for _, entry := range entries {
		*count++
		if *count > MaxInspectionEntries {
			return ErrLimit
		}
		if strings.HasSuffix(entry.Name(), ".conf") {
			return collision("unowned exact, prefix or type-wide drop-in")
		}
	}
	return nil
}

func inspectOwnedFile(ctx context.Context, dir *os.File, name string, expected [32]byte, budget *int) (result error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("open owned unit for inspection: %w", err)
	}
	metadata := os.NewFile(uintptr(fd), name)
	defer func() { result = errors.Join(result, metadata.Close()) }()
	info, err := metadata.Stat()
	if err != nil {
		return &operationError{"inspect owned unit metadata", err}
	}
	if info.Mode() != modeFilePublic || info.Size() > MaxUnitBytes {
		return collision("owned unit is not a bounded regular 0644 file")
	}
	*budget += int(info.Size())
	if *budget > MaxSnapshotBytes {
		return ErrLimit
	}
	var stat unix.Stat_t
	if fstatErr := unix.Fstat(fd, &stat); fstatErr != nil {
		return fmt.Errorf("inspect owned unit link count: %w", fstatErr)
	}
	if stat.Nlink != 1 {
		return collision("owned unit has additional hard links")
	}
	var filesystem unix.Statfs_t
	if fstatfsErr := unix.Fstatfs(fd, &filesystem); fstatfsErr != nil {
		return fmt.Errorf("identify owned unit filesystem: %w", fstatfsErr)
	}
	if filesystem.Type == unix.AUTOFS_SUPER_MAGIC {
		return collision("owned unit resides on autofs")
	}
	// Reopen the pinned regular inode, not its mutable load-path name. This
	// kernel-owned magic link avoids following an attacker-replaced path.
	readFD, err := unix.Open("/proc/self/fd/"+strconv.Itoa(fd), unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("reopen pinned unit for hashing: %w", err)
	}
	f := os.NewFile(uintptr(readFD), name)
	defer func() { result = errors.Join(result, f.Close()) }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, MaxUnitBytes+1))
	if err != nil {
		return &operationError{"hash owned unit contents", err}
	}
	if n != info.Size() || [32]byte(h.Sum(nil)) != expected {
		return collision("owned unit bytes changed outside adbind")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("inspect desired automount links: %w", err)
	}
	return nil
}

func inspectLinks(ctx context.Context, dir *os.File, directory string, links []BootLink, owned Ownership) error {
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("check desired automount link collision: %w", err)
		}
		name := path.Base(link.Path)
		var stat unix.Stat_t
		err := unix.Fstatat(int(dir.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("inspect boot link metadata: %w", err)
		}
		expected, ok := owned.Links[directory+"/"+WantsDirectory+"/"+name]
		if !ok || stat.Mode&unix.S_IFMT != unix.S_IFLNK {
			return collision("unowned or non-symlink boot link")
		}
		buf := make([]byte, 4096)
		n, err := unix.Readlinkat(int(dir.Fd()), name, buf)
		if err != nil {
			return fmt.Errorf("read owned boot link target: %w", err)
		}
		if n == len(buf) || string(buf[:n]) != expected {
			return collision("owned boot-link target changed")
		}
	}
	return nil
}

func inspectionChildDirectory(parent *os.File, name string) (*os.File, error) {
	var stat unix.Statfs_t
	if err := unix.Fstatfs(int(parent.Fd()), &stat); err != nil {
		return nil, fmt.Errorf("identify unit directory filesystem: %w", err)
	}
	if stat.Type == unix.AUTOFS_SUPER_MAGIC {
		return nil, collision("inspection would traverse autofs")
	}
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open unit inspection directory component: %w", err)
	}
	f := os.NewFile(uintptr(fd), name)
	if filesystemErr := unix.Fstatfs(fd, &stat); filesystemErr != nil || stat.Type == unix.AUTOFS_SUPER_MAGIC {
		if filesystemErr == nil {
			filesystemErr = collision("inspection encountered autofs")
		}
		return nil, errors.Join(filesystemErr, f.Close())
	}
	readFD, err := unix.Openat(fd, ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	closeErr := f.Close()
	if err != nil || closeErr != nil {
		if readFD >= 0 {
			closeErr = errors.Join(closeErr, unix.Close(readFD))
		}
		return nil, errors.Join(err, closeErr)
	}
	return os.NewFile(uintptr(readFD), name), nil
}

var errMissingInspectionDirectory = errors.New("optional unit inspection directory is absent")

func inspectionDirectory(value string) (*os.File, error) {
	root, err := os.Open("/")
	if err != nil {
		return nil, fmt.Errorf("open root for unit inspection: %w", err)
	}
	for component := range strings.SplitSeq(strings.TrimPrefix(value, "/"), "/") {
		next, err := inspectionChildDirectory(root, component)
		closeErr := root.Close()
		if err != nil || closeErr != nil {
			if next != nil {
				closeErr = errors.Join(closeErr, next.Close())
			}
			if closeErr == nil && errors.Is(err, os.ErrNotExist) {
				return nil, errMissingInspectionDirectory
			}
			return nil, errors.Join(err, closeErr)
		}
		root = next
	}
	return root, nil
}
