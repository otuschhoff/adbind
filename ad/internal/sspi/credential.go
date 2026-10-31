package sspi

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"
)

type Credential struct {
	mu        sync.Mutex
	owned     session
	principal string
	create    func(context.Context) (session, error)
}

func NewCredential(ctx context.Context) (*Credential, error) {
	return newCredential(ctx, acquire)
}

func newCredential(ctx context.Context, create func(context.Context) (session, error)) (*Credential, error) {
	value, err := create(ctx)
	if value == nil {
		return nil, errors.Join(err, errors.New("SSPI provider returned no credential owner"))
	}
	owned := &Credential{owned: value, create: create}
	if err != nil {
		return owned, err
	}
	principal, err := value.Principal()
	if err != nil || principal == "" || ctx.Err() != nil {
		return owned, errors.Join(err, ctx.Err(), errors.New("SSPI credential identity unavailable"))
	}
	owned.principal = principal
	return owned, nil
}

func (c *Credential) Principal() string { return c.principal }

func (c *Credential) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owned == nil {
		return nil
	}
	err := c.owned.Close()
	if err == nil {
		c.owned = nil
	}
	return err
}

func (c *Credential) newSession(ctx context.Context) (session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.owned == nil {
		return nil, errors.New("SSPI credential lease released")
	}
	value, err := c.create(ctx)
	if value == nil {
		return nil, errors.Join(err, errors.New("SSPI provider returned no credential owner"))
	}
	if err != nil {
		return value, err
	}
	principal, err := value.Principal()
	if err != nil || principal != c.principal || ctx.Err() != nil {
		return value, errors.Join(err, ctx.Err(), errors.New("SSPI current logon identity changed"))
	}
	return value, nil
}

func (c *Credential) ServiceTicket(ctx context.Context, target string) (_ time.Time, cleanup func() error, err error) {
	if err := validateTarget(target); err != nil {
		return time.Time{}, nil, err
	}
	value, err := c.newSession(ctx)
	if value != nil {
		cleanup = value.Close
	}
	if err != nil {
		return time.Time{}, cleanup, err
	}
	token, _, err := value.Initialize(ctx, target, nil, nil, false)
	clear(token)
	if err != nil {
		return time.Time{}, cleanup, err
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, cleanup, err
	}
	expiry, err := value.Expiry()
	if err != nil || !expiry.After(time.Now()) {
		return time.Time{}, cleanup, errors.Join(err, errors.New("SSPI service ticket expiry unavailable or expired"))
	}
	return expiry, cleanup, nil
}

func validateTarget(target string) error {
	if target == "" || len(target) > 1024 || strings.ContainsAny(target, "\\\x00\r\n\t ") ||
		strings.Count(target, "@") > 1 || !strings.Contains(target, "/") {
		return errors.New("invalid SSPI service principal")
	}
	for _, part := range strings.Split(strings.Split(target, "@")[0], "/") {
		if part == "" {
			return errors.New("empty SSPI service principal component")
		}
	}
	return nil
}
