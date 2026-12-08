package kerberos

import (
	"context"
	"slices"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/gokrb5/v8/credentials"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

const fileTicketLockTimeout = 250 * time.Millisecond

func (lease *Lease) softwareServiceTicket(ctx context.Context, held *credential.Lease, service string) (
	messages.Ticket, types.EncryptionKey, bool, credential.ServiceTicketDetails, error,
) {
	lease.publishMu.Lock()
	path := lease.ccachePath
	lease.publishMu.Unlock()
	if path == "" {
		ticket, key, cached, details, err := credential.ServiceTicketWithDetails(ctx, held, service)
		return ticket, key, cached, details, err //nolint:wrapcheck // Preserve ticket-selection diagnostics.
	}
	started := time.Now()
	ticket, key, cached, details, export, warning, err := credential.ServiceTicketFromFile(ctx, held, service,
		func(work context.Context, principal credentials.Principal) (*credentials.CCache, error) {
			work, cancel := context.WithTimeout(work, fileTicketLockTimeout)
			defer cancel()
			return loadServiceCCache(work, path, principal)
		}, lease.owner.options.CCacheWriteBack)
	if warning != nil {
		lease.owner.options.Hooks.Completed(ctx, "ccache_ticket_lookup", started, ccacheObserveError(warning))
	}
	if export != nil {
		defer credential.EraseCredentialExport(export)
		if err == nil {
			lease.writeBackServiceTicket(ctx, path, export)
		}
	}
	return ticket, key, cached, details, err //nolint:wrapcheck // Preserve ticket-selection diagnostics.
}

func loadServiceCCache(ctx context.Context, path string, principal credentials.Principal) (*credentials.CCache, error) {
	body, err := readFileCCache(ctx, path)
	if err != nil {
		return nil, err
	}
	defer clear(body)
	cache := new(credentials.CCache)
	if cache.Unmarshal(body) != nil {
		credential.EraseCredentialExport(cache)
		return nil, ErrCCacheInvalid
	}
	if !sameCCachePrincipal(cache.DefaultPrincipal, principal) {
		credential.EraseCredentialExport(cache)
		return nil, ErrCCachePrincipalMismatch
	}
	return cache, nil
}

func sameCCachePrincipal(a, b credentials.Principal) bool {
	return a.Realm == b.Realm && slices.Equal(a.PrincipalName.NameString, b.PrincipalName.NameString)
}

func (lease *Lease) writeBackServiceTicket(ctx context.Context, path string, export *credentials.CCache) {
	started := time.Now()
	work, cancel := context.WithTimeout(ctx, fileTicketLockTimeout)
	defer cancel()
	err := appendFileTicket(work, path, export, func(appendRecord func() error) error {
		lease.publishMu.Lock()
		defer lease.publishMu.Unlock()
		lease.owner.mu.Lock()
		defer lease.owner.mu.Unlock()
		switch {
		case lease.released.Load() || lease.owner.closed:
			return ErrClosed
		case lease.owner.generation != lease.generation || lease.ccachePath != path:
			return ErrCredentialsChanged
		case work.Err() != nil:
			return work.Err()
		}
		return appendRecord()
	})
	lease.owner.options.Hooks.Completed(ctx, "ccache_write_back", started, ccacheObserveError(err))
}
