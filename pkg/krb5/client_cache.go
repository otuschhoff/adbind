package krb5

import (
	"context"
	"fmt"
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
		return nil, fmt.Errorf("initialize Kerberos client cache: %w", err)
	}
	cache, ok := value.(*core.Cache)
	if !ok || cache == nil {
		return nil, fmt.Errorf("expected a managed Kerberos client cache, got %T", value)
	}
	return &memoryClientCache{cache}, nil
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

func (c *memoryClientCache) acquire(ctx context.Context, key string, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, error) {
	lease, _, err := c.AcquireControlled(ctx, key, adaptCreator(creator))
	if err != nil {
		return lease, fmt.Errorf("acquire managed Kerberos client: %w", err)
	}
	return lease, nil
}

func (c *memoryClientCache) acquireEpoch(ctx context.Context, key string, epoch uint64, creator func(context.Context) (*client.Client, *clientControl, error)) (*ClientLease, bool, error) {
	lease, cached, err := c.AcquireEpoch(ctx, key, epoch, adaptCreator(creator))
	if err != nil {
		return lease, cached, fmt.Errorf("acquire managed Kerberos client for current epoch: %w", err)
	}
	return lease, cached, nil
}

func (c *memoryClientCache) borrowExisting(value *client.Client) (*ClientLease, error) {
	lease, err := c.BorrowExisting(value)
	if err != nil {
		return lease, fmt.Errorf("borrow cached Kerberos client: %w", err)
	}
	return lease, nil
}
func (c *memoryClientCache) prune() { c.Prune() }
