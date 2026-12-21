// Package reconfigure manages immutable runtime configuration generations.
package reconfigure

import (
	"context"
	"errors"

	"github.com/otuschhoff/adbind/pkg/automount"
)

// AutomountChanges reports validated generation changes to automount consumers.
func (manager *Manager) AutomountChanges() <-chan struct{} {
	if manager == nil {
		return nil
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.generationChanged
}

// BorrowAutomount pins credentials without holding the request admission lock.
// Publication shares the reload gate, so a retired scan cannot publish.
func (manager *Manager) BorrowAutomount(ctx context.Context) (*automount.CycleLease, error) {
	if manager == nil {
		return nil, ErrClosed
	}
	entry, release, err := manager.acquire(ctx)
	if err != nil {
		return nil, err
	}
	if entry.candidate.MachineRead == nil {
		release()
		return nil, errors.New("protected automount generation is not ready")
	}
	return &automount.CycleLease{
		Config: entry.snapshot.Config.Snapshot(), Revision: entry.revision,
		Context: entry.context, Borrow: entry.candidate.MachineRead, Close: release,
		Publish: func(ctx context.Context, apply func(context.Context) error) error {
			if ctx == nil || apply == nil {
				return errors.New("automount publish requires context and callback")
			}
			select {
			case manager.gate <- struct{}{}:
				defer func() { <-manager.gate }()
			case <-ctx.Done():
				return ctx.Err()
			case <-entry.context.Done():
				return ErrChanged
			}
			if entry.context.Err() != nil {
				return ErrChanged
			}
			return apply(ctx)
		},
	}, nil
}
