//go:build linux

package automount

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"

	"golang.org/x/sys/unix"
)

func (p *Publisher) stageArtifacts(ctx context.Context, tx *PublicationTransaction) (err error) {
	j := tx.journal
	stagePath := stageName(j.ID)
	stage, _, err := p.directory(ctx, p.paths.units+"/"+stagePath, true, true)
	if err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	defer func() { err = errors.Join(err, stage.Close()) }()
	var stageStat unix.Stat_t
	if statErr := unix.Fstat(int(stage.Fd()), &stageStat); statErr != nil {
		return fmt.Errorf("record publication staging directory identity: %w", statErr)
	}
	tx.journal.Stage = ArtifactIdentity{Path: UnitDirectory + "/" + stagePath, Device: stageStat.Dev, Inode: stageStat.Ino}
	if saveErr := p.saveJournal(ctx, tx.journal); saveErr != nil {
		return errors.Join(ErrRecoveryRequired, saveErr)
	}
	preparedIndexes := make(map[string]int, len(tx.journal.New.Identities))
	for i, id := range tx.journal.New.Identities {
		preparedIndexes[id.Path] = i
	}
	names, err := p.stageUnitFiles(ctx, stage, tx, preparedIndexes)
	if err != nil {
		return err
	}
	if err := p.stageBootLinks(ctx, stage, tx, preparedIndexes); err != nil {
		return err
	}
	if err := p.sync(ctx, stage, "staged-units"); err != nil {
		return err
	}
	if len(names) != 0 {
		if err := p.deps.Verify(ctx, p.physical(p.paths.units)+"/"+stagePath, slices.Clone(names)); err != nil {
			return &operationError{"verify staged systemd units", err}
		}
	}
	tx.journal.Verified = true
	if err := validateManifest(ctx, tx.journal.New); err != nil {
		return err
	}
	if err := p.saveJournal(ctx, tx.journal); err != nil {
		return errors.Join(ErrRecoveryRequired, err)
	}
	return nil
}

func (p *Publisher) stageUnitFiles(ctx context.Context, stage *os.File, tx *PublicationTransaction, preparedIndexes map[string]int) ([]string, error) {
	names := make([]string, 0, len(tx.journal.New.Files))
	for _, file := range tx.journal.New.Files {
		if err := p.write(ctx, stage, file.Name, file.Data, modeFilePublic); err != nil {
			return nil, err
		}
		entry, err := p.read(ctx, stage, file.Name, modeFilePublic, MaxUnitBytes)
		if err != nil || !bytes.Equal(entry.data, file.Data) {
			return nil, errors.Join(ErrOwnership, err)
		}
		setPreparedIdentity(&tx.journal.New, preparedIndexes[file.Path], entry.stat)
		names = append(names, file.Name)
	}
	return names, nil
}

func (p *Publisher) stageBootLinks(ctx context.Context, stage *os.File, tx *PublicationTransaction, preparedIndexes map[string]int) error {
	j := tx.journal
	newLinks := make(map[string]BootLink, len(j.New.Links))
	for _, link := range j.New.Links {
		newLinks[path.Base(link.Path)] = link
	}
	for i, name := range linkNames(j.Old, j.New) {
		link, ok := newLinks[name]
		if !ok {
			continue
		}
		temp := fmt.Sprintf("link-%d", i)
		if err := p.boundary(ctx, "symlink:"+temp, func() error { return unix.Symlinkat(link.Target, int(stage.Fd()), temp) }); err != nil {
			return err
		}
		entry, err := p.read(ctx, stage, temp, 0, 0)
		if err != nil {
			return err
		}
		setPreparedIdentity(&tx.journal.New, preparedIndexes[link.Path], entry.stat)
	}
	return nil
}

func setPreparedIdentity(m *Manifest, index int, stat unix.Stat_t) {
	if m.Identities[index].Inode == 0 {
		m.Identities[index].Device, m.Identities[index].Inode = stat.Dev, stat.Ino
	}
}

func stageName(id string) string { return ".adbind-automount-stage-" + id }

func (p *Publisher) cleanStage(ctx context.Context, tx *PublicationTransaction) (result error) {
	stage, _, err := p.directory(ctx, p.paths.units+"/"+stageName(tx.journal.ID), false, true)
	if errors.Is(err, unix.ENOENT) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, stage.Close()) }()
	if err := checkStageIdentity(stage, tx.journal.Stage); err != nil {
		return err
	}
	if err := p.cleanStageEntries(ctx, stage, stageCleanupNames(tx)); err != nil {
		return err
	}
	if err := p.sync(ctx, stage, "stage-cleanup"); err != nil {
		return err
	}
	if err := p.boundary(ctx, "delete:"+stageName(tx.journal.ID), func() error {
		if err := p.lease(ctx); err != nil {
			return err
		}
		if err := p.checkStage(ctx, stage); err != nil {
			return err
		}
		return unix.Unlinkat(int(p.units.Fd()), stageName(tx.journal.ID), unix.AT_REMOVEDIR)
	}); err != nil {
		return err
	}
	return p.sync(ctx, p.units, "stage-directory-cleanup")
}

func stageCleanupNames(tx *PublicationTransaction) map[string]bool {
	expected := make(map[string]bool)
	for _, f := range tx.journal.New.Files {
		expected[f.Name] = true
	}
	for _, name := range verificationTargets() {
		expected[name] = true
	}
	for i := range len(tx.journal.Old.Files) + len(tx.journal.New.Files) {
		expected[fmt.Sprintf("write-%d", i)] = true
		expected[fmt.Sprintf("trash-%d", i)] = true
	}
	for i := range len(tx.journal.Old.Links) + len(tx.journal.New.Links) {
		expected[fmt.Sprintf("link-%d", i)] = true
		expected[fmt.Sprintf("link-trash-%d", i)] = true
	}
	return expected
}

func (p *Publisher) cleanStageEntries(ctx context.Context, stage *os.File, expected map[string]bool) error {
	for {
		entries, readErr := stage.ReadDir(128)
		if readErr != nil && !errors.Is(readErr, os.ErrNotExist) && !errors.Is(readErr, io.EOF) {
			return &operationError{"list staging directory for cleanup", readErr}
		}
		for _, entry := range entries {
			if !expected[entry.Name()] {
				return ErrOwnership
			}
			if err := p.unlinkStageEntry(ctx, stage, entry.Name()); err != nil {
				return err
			}
		}
		if errors.Is(readErr, io.EOF) {
			return nil
		}
	}
}

func (p *Publisher) unlinkStageEntry(ctx context.Context, stage *os.File, name string) error {
	var stat unix.Stat_t
	if err := unix.Fstatat(int(stage.Fd()), name, &stat, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("inspect staging entry before removal: %w", err)
	}
	if stat.Uid != p.paths.uid || stat.Nlink != 1 || stat.Mode&unix.S_IFMT != unix.S_IFREG && stat.Mode&unix.S_IFMT != unix.S_IFLNK {
		return ErrOwnership
	}
	return p.unlink(ctx, stage, name, false)
}
