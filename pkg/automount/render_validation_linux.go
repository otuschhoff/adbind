package automount

import (
	"context"
	"errors"
	"fmt"
)

func validateGeneration(ctx context.Context, g *Generation) error {
	if g == nil || len(g.Files) > 2*MaxMountPairs || len(g.Metadata) > MaxMountPairs || len(g.Links) > MaxMountPairs || len(g.credentials) > MaxMountPairs {
		return ErrLimit
	}
	size, err := renderedFileSize(ctx, g.Files)
	if err != nil {
		return err
	}
	for _, l := range g.Links {
		size += len(l.Path) + len(l.Target) + 64
		if size > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	for _, m := range g.Metadata {
		size += len(m.Where) + len(m.MountUnit) + len(m.AutomountUnit) + len(m.Source.MapDN) + len(m.Source.EntryDN) + len(m.Source.Key) +
			len(m.MasterSource.MapDN) + len(m.MasterSource.EntryDN) + len(m.MasterSource.Key) + 256
		if size > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	for _, c := range g.credentials {
		size += len(c) + 32
		if size > MaxSnapshotBytes {
			return ErrLimit
		}
	}
	if g.seal == ([32]byte{}) || generationHash(g, true) != g.seal {
		return errors.New("rendered automount generation was modified")
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("finish validating rendered generation: %w", contextErr)
	}
	return nil
}

func renderedFileSize(ctx context.Context, files []UnitFile) (int, error) {
	size := 0
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return 0, fmt.Errorf("validate rendered automount files: %w", err)
		}
		size += len(file.Name) + len(file.Path) + len(file.Data) + 128
		if len(file.Data) > MaxUnitBytes || size > MaxSnapshotBytes {
			return 0, ErrLimit
		}
	}
	return size, nil
}
