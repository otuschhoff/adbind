//go:build linux

package automount

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

func checkStageIdentity(stage *os.File, expected ArtifactIdentity) error {
	if expected == (ArtifactIdentity{}) {
		return nil
	}
	var stat unix.Stat_t
	if err := unix.Fstat(int(stage.Fd()), &stat); err != nil {
		return fmt.Errorf("inspect staging directory identity: %w", err)
	}
	if stat.Dev != expected.Device || stat.Ino != expected.Inode {
		return ErrOwnership
	}
	return nil
}

func (p *Publisher) checkStage(ctx context.Context, stage *os.File) (result error) {
	visible, _, err := p.directory(ctx, stage.Name(), false, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, visible.Close()) }()
	held, err := stage.Stat()
	if err != nil {
		return &operationError{"inspect held staging directory", err}
	}
	current, err := visible.Stat()
	if err != nil {
		return &operationError{"inspect visible staging directory", err}
	}
	if !os.SameFile(held, current) {
		return ErrOwnership
	}
	return nil
}

func fileNames(a, b Manifest) []string {
	names := make([]string, 0, len(a.Files)+len(b.Files))
	for _, f := range a.Files {
		names = append(names, f.Name)
	}
	for _, f := range b.Files {
		names = append(names, f.Name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

func linkNames(a, b Manifest) []string {
	names := make([]string, 0, len(a.Links)+len(b.Links))
	for _, l := range a.Links {
		names = append(names, path.Base(l.Path))
	}
	for _, l := range b.Links {
		names = append(names, path.Base(l.Path))
	}
	slices.Sort(names)
	return slices.Compact(names)
}

type expectedArtifact struct {
	exists bool
	data   []byte
	link   string
	id     ArtifactIdentity
}

func expectedArtifacts(m Manifest, link bool) map[string]expectedArtifact {
	ids := identityMap(m)
	result := make(map[string]expectedArtifact)
	if link {
		for _, l := range m.Links {
			result[path.Base(l.Path)] = expectedArtifact{exists: true, link: l.Target, id: ids[l.Path]}
		}
	} else {
		for _, f := range m.Files {
			result[f.Name] = expectedArtifact{exists: true, data: f.Data, id: ids[f.Path]}
		}
	}
	return result
}

func matchesArtifact(actual diskEntry, wanted expectedArtifact) bool {
	if actual.exists != wanted.exists {
		return false
	}
	if !wanted.exists {
		return true
	}
	return wanted.id.Inode != 0 && actual.stat.Ino == wanted.id.Inode && actual.stat.Dev == wanted.id.Device &&
		actual.link == wanted.link && bytes.Equal(actual.data, wanted.data)
}

func (p *Publisher) reconcile(ctx context.Context, tx *PublicationTransaction, from, to Manifest) (result error) {
	stage, _, err := p.directory(ctx, p.paths.units+"/"+stageName(tx.journal.ID), true, true)
	if err != nil {
		return err
	}
	defer func() { result = errors.Join(result, stage.Close()) }()
	if err := checkStageIdentity(stage, tx.journal.Stage); err != nil {
		return err
	}
	oldFiles, newFiles := expectedArtifacts(from, false), expectedArtifacts(to, false)
	oldLinks, newLinks := expectedArtifacts(from, true), expectedArtifacts(to, true)
	names := fileNames(tx.journal.Old, tx.journal.New)
	links := linkNames(tx.journal.Old, tx.journal.New)
	// Boot links are removed first; all mount definitions precede automount
	// definitions and only then their boot links. AM05 handles actual jobs.
	if err := p.moveLinks(ctx, stage, links, oldLinks, newLinks, false); err != nil {
		return err
	}
	for _, kind := range []string{unitSuffixMount, unitSuffixAutomount} {
		if err := p.moveDefinitions(ctx, stage, names, oldFiles, newFiles, kind, true); err != nil {
			return err
		}
	}
	if err := p.moveLinks(ctx, stage, links, oldLinks, newLinks, true); err != nil {
		return err
	}
	for _, kind := range []string{unitSuffixAutomount, unitSuffixMount} {
		if err := p.moveDefinitions(ctx, stage, names, oldFiles, newFiles, kind, false); err != nil {
			return err
		}
	}
	return p.verifyOwned(ctx, to)
}

func (p *Publisher) moveLinks(ctx context.Context, stage *os.File, names []string, old, next map[string]expectedArtifact, install bool) error {
	for i, name := range names {
		if next[name].exists != install {
			continue
		}
		if err := p.moveArtifact(ctx, stage, p.wants, name,
			fmt.Sprintf("link-%d", i), fmt.Sprintf("link-trash-%d", i), old[name], next[name], true); err != nil {
			return err
		}
	}
	return nil
}

func (p *Publisher) moveDefinitions(ctx context.Context, stage *os.File, names []string, old, next map[string]expectedArtifact, kind string, install bool) error {
	for i, name := range names {
		if !strings.HasSuffix(name, kind) || next[name].exists != install {
			continue
		}
		if err := p.moveArtifact(ctx, stage, p.units, name,
			name, fmt.Sprintf("trash-%d", i), old[name], next[name], false); err != nil {
			return err
		}
	}
	return nil
}

func (p *Publisher) moveArtifact(ctx context.Context, stage, destination *os.File, name, temp, trash string, old, next expectedArtifact, link bool) error {
	mode := uint32(modeFilePublic)
	maximum := MaxUnitBytes
	if link {
		mode, maximum = 0, 0
	}
	current, err := p.read(ctx, destination, name, mode, maximum)
	if err != nil {
		return err
	}
	// Absence after a removal is accepted only with the exact previous inode
	// retained in this transaction's private stage directory.
	if !current.exists && !next.exists && old.exists {
		_, err = p.findStagedArtifact(ctx, stage, temp, trash, mode, maximum, old)
		return err
	}
	if matchesArtifact(current, next) {
		return nil
	}
	if !matchesArtifact(current, old) {
		return ErrOwnership
	}
	if !next.exists {
		return p.removeArtifact(ctx, stage, destination, name, trash, mode, maximum, old)
	}
	source, err := p.findStagedArtifact(ctx, stage, temp, trash, mode, maximum, next)
	if err != nil {
		return err
	}
	if source == "" {
		return ErrOwnership
	}
	flag := uint(unix.RENAME_NOREPLACE)
	if current.exists {
		flag = unix.RENAME_EXCHANGE
	}
	if renameErr := p.renameArtifact(ctx, "rename-install:"+name, stage, stage, source, destination, name, flag); renameErr != nil {
		return renameErr
	}
	if current.exists {
		if exchangeErr := p.verifyExchange(ctx, stage, destination, name, source, mode, maximum, old, next); exchangeErr != nil {
			return exchangeErr
		}
	}
	return errors.Join(p.sync(ctx, stage, "installed-artifact"), p.sync(ctx, destination, "installed-definition"))
}

func (p *Publisher) findStagedArtifact(ctx context.Context, stage *os.File, temp, trash string, mode uint32, maximum int, want expectedArtifact) (string, error) {
	for _, name := range []string{temp, trash} {
		saved, err := p.read(ctx, stage, name, mode, maximum)
		if err != nil {
			return "", err
		}
		if matchesArtifact(saved, want) {
			return name, nil
		}
	}
	return "", ErrOwnership
}

func (p *Publisher) removeArtifact(ctx context.Context, stage, destination *os.File, name, trash string, mode uint32, maximum int, old expectedArtifact) error {
	if err := p.renameArtifact(ctx, "rename-remove:"+name, stage, destination, name, stage, trash, unix.RENAME_NOREPLACE); err != nil {
		return err
	}
	saved, err := p.read(ctx, stage, trash, mode, maximum)
	if err != nil {
		return err
	}
	if matchesArtifact(saved, old) {
		return errors.Join(p.sync(ctx, stage, "removed-artifact"), p.sync(ctx, destination, "removed-definition"))
	}
	restoreErr := p.renameArtifact(ctx, "rename-restore:"+name, stage, stage, trash, destination, name, unix.RENAME_NOREPLACE)
	if restoreErr == nil {
		restoreErr = errors.Join(p.sync(ctx, stage, "restored-artifact"), p.sync(ctx, destination, "restored-definition"))
	}
	return errors.Join(ErrOwnership, restoreErr)
}

func (p *Publisher) verifyExchange(ctx context.Context, stage, destination *os.File, name, source string, mode uint32, maximum int, old, next expectedArtifact) error {
	swapped, err := p.read(ctx, stage, source, mode, maximum)
	if err == nil && matchesArtifact(swapped, old) {
		return nil
	}
	visible, checkErr := p.read(ctx, destination, name, mode, maximum)
	if checkErr == nil && matchesArtifact(visible, next) {
		checkErr = p.renameArtifact(ctx, "rename-restore:"+name, stage, stage, source, destination, name, unix.RENAME_EXCHANGE)
		if checkErr == nil {
			checkErr = errors.Join(p.sync(ctx, stage, "restored-artifact"), p.sync(ctx, destination, "restored-definition"))
		}
	}
	return errors.Join(ErrOwnership, err, checkErr)
}

func (p *Publisher) renameArtifact(ctx context.Context, boundary string, stage, from *os.File, source string, to *os.File, target string, flag uint) error {
	return p.boundary(ctx, boundary, func() error {
		if err := p.lease(ctx); err != nil {
			return err
		}
		if err := p.checkStage(ctx, stage); err != nil {
			return err
		}
		return unix.Renameat2(int(from.Fd()), source, int(to.Fd()), target, flag)
	})
}
