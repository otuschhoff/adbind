//go:build linux

package automount

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func (p *Publisher) preflight(ctx context.Context, g *Generation, old, next Manifest) error {
	if err := p.verifyOwned(ctx, old); err != nil {
		return err
	}

	if err := p.guard(ctx, changes(old, next)); err != nil {
		return err
	}
	retiring := make(map[string]bool)
	for _, name := range changes(old, next).RemovedUnits {
		retiring[name] = true
	}
	checker := CollisionChecker{Systemd: p.deps.Systemd, UnitDirectory: p.physical(p.paths.units), retiring: retiring}
	if err := checker.Check(ctx, g, p.ownership(old)); err != nil {
		return err
	}
	return p.revalidateCandidate(ctx, next)
}

func (p *Publisher) checkCandidateCollisions(ctx context.Context, old, next Manifest) error {
	g := &Generation{
		Files: next.Files, Links: next.Links, Metadata: next.Metadata, Hash: next.Hash, CompilationHash: next.CompilationHash,
		SnapshotHash: next.SnapshotHash, SourceHash: next.SourceHash, PolicyHash: next.PolicyHash, credentials: next.Credentials,
	}
	g.seal = generationHash(g, true)
	retiring := make(map[string]bool)
	for _, name := range changes(old, next).RemovedUnits {
		retiring[name] = true
	}
	checker := CollisionChecker{Systemd: p.deps.Systemd, UnitDirectory: p.physical(p.paths.units), retiring: retiring}
	return checker.Check(ctx, g, p.ownership(old))
}

func (p *Publisher) revalidateCandidate(ctx context.Context, next Manifest) error {
	for _, credential := range next.Credentials {
		if err := p.credentials(ctx, credential); err != nil {
			return errors.Join(ErrCredentials, &operationError{"revalidate publication credentials", err})
		}
	}
	body, err := p.readInventory(ctx, p.paths.mountinfo, false)
	if err != nil {
		return err
	}
	mounts, err := parseMountInfo(ctx, body)
	if err != nil {
		return err
	}
	body, err = p.readInventory(ctx, p.paths.fstab, true)
	if err != nil {
		return err
	}
	fstab, err := parseFstab(ctx, body)
	if err != nil {
		return err
	}
	owned := make(map[string]bool)
	for _, m := range p.current.Metadata {
		owned[m.Where] = true
	}
	for _, m := range next.Metadata {
		if targetErr := p.revalidateTarget(ctx, m.Where, owned[m.Where], mounts, fstab); targetErr != nil {
			return targetErr
		}
	}
	return nil
}

func (p *Publisher) revalidateTarget(ctx context.Context, target string, owned bool, mounts, fstab []mountRecord) error {
	covered := false
	for _, mounted := range mounts {
		atTarget := mounted.target == target
		if atTarget && !owned || mounted.kind == "autofs" && !atTarget && within(target, mounted.target) {
			return collision("mount-table conflict at publication target or autofs ancestor")
		}
		covered = covered || atTarget && owned
	}
	for _, declared := range fstab {
		if declared.target == target || declared.automount && (within(target, declared.target) || within(declared.target, target)) {
			return collision("fstab declaration or automount overlaps publication")
		}
	}
	return p.checkTarget(ctx, target, covered)
}

func (p *Publisher) checkTarget(ctx context.Context, target string, covered bool) (result error) {
	fd, err := unix.FcntlInt(p.root.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return fmt.Errorf("duplicate root descriptor for target preflight: %w", err)
	}
	defer func() { result = errors.Join(result, unix.Close(fd)) }()
	parts := strings.Split(target[1:], "/")
	for i, component := range parts {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("inspect mount target components: %w", err)
		}
		if err := checkPublisherDirectory(fd, p.paths.uid, false); err != nil {
			return err
		}
		// A previously owned mounted target hides its local directory. Do not
		// consult remote inode attributes or trigger autofs to inspect it.
		// The mandatory AM05 guard defers changes until it is safely inactive.
		if covered && i == len(parts)-1 {
			return nil
		}
		next, err := unix.Openat(fd, component, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		if err != nil {
			return errors.Join(ErrOwnership, err)
		}
		closeErr := unix.Close(fd)
		fd = next
		if closeErr != nil {
			return fmt.Errorf("close target parent descriptor: %w", closeErr)
		}
	}
	return checkPublisherDirectory(fd, p.paths.uid, false)
}

func (p *Publisher) readInventory(ctx context.Context, logical string, optional bool) (_ []byte, result error) {
	if logical == "/proc/self/mountinfo" && p.paths.root == "/" {
		return readKernelMountInventory(ctx)
	}
	dir, _, err := p.directory(ctx, path.Dir(logical), false, false)
	if errors.Is(err, unix.ENOENT) && optional {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	var stat unix.Stat_t
	err = unix.Fstatat(int(dir.Fd()), path.Base(logical), &stat, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) && optional {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("inspect mount inventory metadata: %w", err)
	}
	mode := stat.Mode & 0o7777
	if mode&0o022 != 0 {
		return nil, ErrOwnership
	}
	entry, err := p.read(ctx, dir, path.Base(logical), mode, MaxSnapshotBytes)
	if err != nil {
		return nil, err
	}
	if !entry.exists && !optional {
		return nil, errors.New("required mount inventory disappeared")
	}
	return entry.data, nil
}

func readKernelMountInventory(ctx context.Context) (_ []byte, result error) {
	file, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("open kernel mount inventory: %w", err)
	}
	defer func() { result = errors.Join(result, file.Close()) }()
	body, err := io.ReadAll(io.LimitReader(contextReader{ctx, file}, MaxSnapshotBytes+1))
	if len(body) > MaxSnapshotBytes {
		return nil, ErrLimit
	}
	if err != nil {
		return body, fmt.Errorf("read kernel mount inventory: %w", err)
	}
	return body, nil
}

type mountRecord struct {
	target, kind string
	automount    bool
}

func unescapeMountPath(value string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		if value[i] != '\\' {
			b.WriteByte(value[i])
			continue
		}
		if i+3 >= len(value) {
			return "", ErrSyntax
		}
		n, err := strconv.ParseUint(value[i+1:i+4], 8, 8)
		if err != nil || !slices.Contains([]uint64{32, 9, 10, 92}, n) {
			return "", ErrSyntax
		}
		b.WriteByte(byte(n))
		i += 3
	}
	target := b.String()
	if target != "/" && !canonicalAbsolute(target) {
		return "", ErrSyntax
	}
	return target, nil
}

func parseMountInfo(ctx context.Context, body []byte) ([]mountRecord, error) {
	result := []mountRecord{}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 4096), MaxValueBytes)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("scan mount information: %w", err)
		}
		head, tail, found := strings.Cut(scanner.Text(), " - ")
		fields, after := strings.Fields(head), strings.Fields(tail)
		if !found || len(fields) < 6 || len(after) < 3 {
			return nil, errors.New("incomplete mountinfo record")
		}
		target, err := unescapeMountPath(fields[4])
		if err != nil {
			return nil, err
		}
		result = append(result, mountRecord{target: target, kind: after[0]})
		if len(result) > MaxInspectionEntries {
			return nil, ErrLimit
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read mount information: %w", err)
	}
	if len(result) == 0 {
		return nil, errors.New("mount inventory is empty")
	}
	return result, nil
}

func parseFstab(ctx context.Context, body []byte) ([]mountRecord, error) {
	result := []mountRecord{}
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 4096), MaxValueBytes)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("scan filesystem table: %w", err)
		}
		record, include, err := parseFstabRecord(scanner.Text())
		if err != nil {
			return nil, err
		}
		if !include {
			continue
		}
		result = append(result, record)
		if len(result) > MaxInspectionEntries {
			return nil, ErrLimit
		}
	}
	if err := scanner.Err(); err != nil {
		return result, fmt.Errorf("read filesystem table: %w", err)
	}
	return result, nil
}

func parseFstabRecord(raw string) (mountRecord, bool, error) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return mountRecord{}, false, nil
	}
	fields := strings.Fields(line)
	for i := 4; i < len(fields); i++ {
		if strings.HasPrefix(fields[i], "#") {
			fields = fields[:i]
			break
		}
	}
	if len(fields) < 4 || len(fields) > 6 {
		return mountRecord{}, false, errors.New("invalid fstab record")
	}
	if fields[1] == "none" || fields[1] == "swap" {
		return mountRecord{}, false, nil
	}
	target, err := unescapeMountPath(fields[1])
	if err != nil {
		return mountRecord{}, false, err
	}
	auto := fields[2] == "autofs"
	for _, o := range strings.Split(fields[3], ",") {
		name, _, _ := strings.Cut(o, "=")
		auto = auto || name == "x-systemd.automount"
	}
	return mountRecord{target: target, kind: fields[2], automount: auto}, true, nil
}

type boundedDiagnostic struct{ bytes int }

func verificationTargets() []string {
	return []string{
		"default.target", "basic.target", "sysinit.target", "local-fs.target", "remote-fs.target",
		"umount.target", "network.target", "network-online.target", "multi-user.target", "shutdown.target",
	}
}

func (b *boundedDiagnostic) Write(data []byte) (int, error) {
	b.bytes += len(data)
	if b.bytes > MaxValueBytes {
		return 0, ErrLimit
	}
	return len(data), nil
}

func verifyStagedUnits(ctx context.Context, directory string, names []string) error {
	return verifyStagedUnitsWithFault(ctx, directory, names, nil)
}

func verifyStagedUnitsWithFault(ctx context.Context, directory string, names []string, fault func(string) error) (result error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	dir, err := inspectionDirectory(directory)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, dir.Close()) }()
	euid := os.Geteuid()
	if euid < 0 || uint64(euid) > uint64(^uint32(0)) {
		return ErrOwnership
	}
	uid := uint32(euid)
	if err := checkPublisherDirectory(int(dir.Fd()), uid, true); err != nil {
		return err
	}
	writer := &Publisher{paths: publisherPaths{uid: uid}, fault: fault}
	if err := ensureVerificationTargets(ctx, writer, dir); err != nil {
		return err
	}
	for start := 0; start < len(names); start += 128 {
		if err := verifyStagedUnitBatch(ctx, directory, names[start:min(start+128, len(names))]); err != nil {
			return err
		}
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish automount publication preflight: %w", err)
	}
	return nil
}

func ensureVerificationTargets(ctx context.Context, writer *Publisher, dir *os.File) error {
	verificationTargetData := []byte("[Unit]\nDescription=Isolated automount publication verification target\n")
	for _, name := range verificationTargets() {
		entry, err := writer.read(ctx, dir, name, 0o644, MaxValueBytes)
		if err != nil {
			return err
		}
		if entry.exists {
			if !bytes.Equal(entry.data, verificationTargetData) {
				return ErrOwnership
			}
		} else if err := writer.write(ctx, dir, name, verificationTargetData, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func verifyStagedUnitBatch(ctx context.Context, directory string, names []string) error {
	args := []string{"verify", "--generators=no", "--man=no", "--"}
	for _, name := range names {
		if _, _, valid := unitTarget(name); !valid {
			return ErrRepresentation
		}
		args = append(args, directory+"/"+name)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-analyze", args...)
	for _, env := range os.Environ() {
		if !strings.HasPrefix(env, "SYSTEMD_") {
			cmd.Env = append(cmd.Env, env)
		}
	}
	cmd.Env = append(cmd.Env, "SYSTEMD_UNIT_PATH="+directory, "SYSTEMD_COLORS=0", "SYSTEMD_LOG_LEVEL=warning", "SYSTEMD_LOG_TARGET=console")
	output := &boundedDiagnostic{}
	cmd.Stdout, cmd.Stderr = output, output
	if err := cmd.Run(); err != nil {
		return &operationError{"native systemd verifier", errors.Join(ctx.Err(), err)}
	}
	if output.bytes != 0 {
		return errors.New("native systemd verification emitted diagnostics")
	}
	return nil
}
