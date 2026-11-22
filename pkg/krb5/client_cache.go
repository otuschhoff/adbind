package krb5

import (
	"context"
	"time"

	core "github.com/otuschhoff/adbind/ad/compat/credential"
	"github.com/otuschhoff/gokrb5/v8/client"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

var (
	// ErrClientCapacity reports that the client cache cannot admit another entry.
	ErrClientCapacity = core.ErrClientCapacity
	// ErrClientExpired reports that a cached client no longer owns a usable credential.
	ErrClientExpired = core.ErrClientExpired
)

type (
	// ClientCacheOptions controls managed Kerberos client cache limits.
	ClientCacheOptions = core.ClientCacheOptions
	// ClientLease pins a cached client until the borrower releases it.
	ClientLease       = core.Lease
	memoryClientCache struct{ *core.Cache }
	clientControl     struct {
		transport core.Transport
		snapshot  *credentials.CCache
		expires   time.Time
	}
)

// NewMemoryClientCache creates a Kerberos client cache with default limits.
func NewMemoryClientCache() ClientCache {
	cache, _ := NewMemoryClientCacheWithOptions(ClientCacheOptions{})
	return cache
}

// NewMemoryClientCacheWithOptions creates a client cache with explicit limits.
func NewMemoryClientCacheWithOptions(options ClientCacheOptions) (ClientCache, error) {
	value, err := core.NewMemoryClientCacheWithOptions(options)
	if err != nil {
		return nil, err
	}
	return &memoryClientCache{value.(*core.Cache)}, nil
}

func adaptCreator(creator func(context.Context) (*client.Client, *clientControl, error)) func(context.Context) (*client.Client, *core.Control, error) {
	return func(ctx context.Context) (*client.Client, *core.Control, error) {
		value, control, err := creator(ctx)
		if control == nil {
			return value, nil, err
		}
		return value, &core.Control{Transport: control.transport, Snapshot: control.snapshot, Expires: control.expires}, err
	}
}

func (c *memoryClientCache) acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	return c.AcquireControlled(ctx, key, adaptCreator(creator))
}

func (c *memoryClientCache) acquireEpoch(ctx context.Context, key string, epoch uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	return c.AcquireEpoch(ctx, key, epoch, adaptCreator(creator))
}

func (c *memoryClientCache) borrowExisting(value *client.Client) (*ClientLease, error) {
	return c.BorrowExisting(value)
}
func (c *memoryClientCache) prune() { c.Prune() }
