package reconfigure

import (
	"context"
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/identityquery"
)

// WithIdentityQueries pins a validated identity-query generation for read.
func (manager *Manager) WithIdentityQueries(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
	if manager == nil {
		return &identityquery.Error{Code: identityquery.Unavailable, Cause: ErrClosed}
	}
	if read == nil {
		return &identityquery.Error{Code: identityquery.InvalidRequest, Cause: errors.New("identity query callback is required")}
	}
	entry, release, err := manager.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	if entry.candidate.Queries == nil {
		return &identityquery.Error{Code: identityquery.Unavailable, Cause: errors.New("protected identity query generation is not ready")}
	}
	request, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(entry.context, cancel)
	defer func() { stop(); cancel() }()
	if err := entry.context.Err(); err != nil {
		return fmt.Errorf("identity query generation retired: %w", err)
	}
	if err := request.Err(); err != nil {
		return fmt.Errorf("begin identity query: %w", err)
	}
	if err := read(request, entry.candidate.Queries); err != nil {
		return err
	}
	return errors.Join(request.Err(), entry.context.Err())
}
