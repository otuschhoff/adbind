package sspi

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v8/iana/flags"
)

const (
	fresh = iota
	continuing
	established
	negotiated
	disposed
)

type Context struct {
	mu                                sync.Mutex
	owned                             session
	ctx                               context.Context
	cancel                            context.CancelFunc
	target, principal                 string
	state, steps, overhead, sendLimit int
	confidential                      bool
	sender, receiver                  uint64
	expiry                            time.Time
	closeErr                          error
	bindings                          []byte
	metadata                          Metadata
}

func (c *Credential) NewContext(ctx context.Context, target string, bindings []byte) (*Context, error) {
	if err := validateTarget(target); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	value, err := c.newSession(ctx)
	if value == nil {
		cancel()
		return nil, err
	}
	return &Context{owned: value, ctx: ctx, cancel: cancel, target: target, principal: c.principal, bindings: bytes.Clone(bindings)}, err
}

func (c *Context) RequireConfidentiality() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != fresh {
		return errors.New("SSPI confidentiality must be requested before context initialization")
	}
	c.confidential = true
	return nil
}

func (c *Context) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, input, []int{flags.APOptionMutualRequired})
}

func (c *Context) InitSecContextWithOptions(target string, input []byte, options []int) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func(err error) ([]byte, bool, error) { return nil, false, c.fail(err) }
	if !strings.Contains(target, "@") && strings.Contains(c.target, "@") {
		target += "@" + strings.Split(c.target, "@")[1]
	}
	for _, option := range options {
		if option != flags.APOptionMutualRequired {
			return fail(errors.New("SSPI only supports mutual Kerberos contexts"))
		}
	}
	if c.owned == nil || target != c.target || len(input) > maxToken || c.steps >= 8 ||
		(c.state != fresh && c.state != continuing) ||
		(c.state == fresh && len(input) != 0) || (c.state == continuing && len(input) == 0) {
		return fail(errors.New("invalid SSPI context target, state or continuation bound"))
	}
	if err := c.ctx.Err(); err != nil {
		return fail(err)
	}
	initial := c.state == fresh
	output, more, err := c.owned.Initialize(c.ctx, target, input, c.bindings, c.confidential)
	c.steps++
	if err != nil || c.ctx.Err() != nil || len(output) > maxToken || (more && len(output) == 0) || (initial && !more) {
		clear(output)
		return fail(errors.Join(err, c.ctx.Err(), errors.New("SSPI token exchange failed or exceeded bounds")))
	}
	c.state = continuing
	if !more {
		proof, err := c.owned.Attributes(c.ctx)
		server := strings.Split(c.target, "@")[0]
		_, expectedRealm, _ := strings.Cut(c.target, "@")
		_, serverRealm, serverHasRealm := strings.Cut(proof.Server, "@")
		if err != nil || !strings.EqualFold(proof.Package, "Kerberos") ||
			!strings.EqualFold(proof.Client, c.principal) ||
			!strings.EqualFold(strings.Split(proof.Server, "@")[0], server) ||
			(serverHasRealm && !strings.EqualFold(serverRealm, expectedRealm)) ||
			proof.Delegated || !proof.Mutual || !proof.Replay || !proof.Sequence || !proof.Integrity ||
			(c.confidential && !proof.Confidential) || !proof.Expires.After(time.Now()) ||
			(proof.KeyBits != 128 && proof.KeyBits != 256) ||
			proof.Trailer <= 0 || proof.Block < 0 || proof.Trailer > maxToken/2 || proof.Block > maxToken/2 {
			clear(output)
			return fail(errors.Join(err, errors.New("SSPI did not prove Kerberos identity, target and protection")))
		}
		c.state, c.expiry, c.overhead = established, proof.Expires, proof.Trailer+proof.Block
		c.metadata = Metadata{
			Established: true, Server: proof.Server, Starts: proof.Starts,
			Expires: proof.Expires, Algorithm: proof.EncryptionAlgorithm, EncryptionName: proof.EncryptionName, KeyBits: proof.KeyBits,
		}
	}
	return output, more, nil
}

func (c *Context) Metadata() Metadata {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.metadata
}

func (c *Context) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != established || !time.Now().Before(c.expiry) || authzid != "" ||
		len(input) == 0 || len(input) > maxToken {
		return nil, c.fail(errors.New("invalid SSPI SASL state, offer or alternate authorization identity"))
	}
	if err := c.ctx.Err(); err != nil {
		return nil, c.fail(err)
	}
	offer, _, err := c.owned.Unwrap(input, uint32(c.receiver))
	defer clear(offer)
	if err != nil || len(offer) != 4 || offer[0]&^byte(7) != 0 {
		return nil, c.fail(errors.Join(err, errors.New("invalid SSPI SASL offer")))
	}
	c.receiver++
	layer := byte(1)
	selection := []byte{1, 0, 0, 0}
	if c.confidential {
		layer = 4
		c.sendLimit = min(int(offer[1])<<16|int(offer[2])<<8|int(offer[3]), maxToken)
		if c.sendLimit <= c.overhead {
			return nil, c.fail(errors.New("SSPI peer frame limit cannot carry a sealed message"))
		}
		selection = []byte{4, byte(maxToken >> 16), byte((maxToken >> 8) & 255), byte(maxToken & 255)}
	}
	if offer[0]&layer == 0 {
		return nil, c.fail(errors.New("SSPI peer did not offer the required protection"))
	}
	output, err := c.owned.Wrap(selection, false, uint32(c.sender))
	if err != nil || len(output) == 0 || len(output) > maxToken || c.ctx.Err() != nil {
		clear(output)
		return nil, c.fail(errors.Join(err, c.ctx.Err(), errors.New("SSPI SASL selection failed")))
	}
	c.sender++
	c.state = negotiated
	clear(c.bindings)
	c.bindings = nil
	c.cancel()
	return output, nil
}

func (c *Context) SealLimits() (int, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != negotiated || !c.confidential {
		return 0, 0, errors.New("SSPI confidentiality is not negotiated")
	}
	return c.sendLimit - c.overhead, maxToken, nil
}

func (c *Context) Wrap(body []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != negotiated || !c.confidential || !time.Now().Before(c.expiry) ||
		c.sender > math.MaxUint32 || len(body) == 0 || len(body) > c.sendLimit-c.overhead {
		return nil, c.fail(errors.New("invalid or expired SSPI sealed message or sequence"))
	}
	output, err := c.owned.Wrap(body, true, uint32(c.sender))
	if err != nil || len(output) == 0 || len(output) > c.sendLimit {
		clear(output)
		return nil, c.fail(errors.Join(err, errors.New("SSPI sealed message failed or exceeded peer bounds")))
	}
	c.sender++
	return output, nil
}

func (c *Context) Unwrap(body []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != negotiated || !c.confidential || !time.Now().Before(c.expiry) ||
		c.receiver > math.MaxUint32 || len(body) == 0 || len(body) > maxToken {
		return nil, c.fail(errors.New("invalid or expired SSPI sealed token or sequence"))
	}
	output, confidential, err := c.owned.Unwrap(body, uint32(c.receiver))
	if err != nil || !confidential || len(output) == 0 || len(output) > maxToken {
		clear(output)
		return nil, c.fail(errors.Join(err, errors.New("SSPI token did not verify confidentiality")))
	}
	c.receiver++
	return output, nil
}

func (c *Context) fail(err error) error { return errors.Join(err, c.dispose()) }

func (c *Context) dispose() error {
	if c.state != disposed {
		c.state = disposed
		if c.cancel != nil {
			c.cancel()
		}
		clear(c.bindings)
		c.bindings = nil
	}
	if c.owned != nil {
		c.closeErr = c.owned.Close()
		if c.closeErr == nil {
			c.owned = nil
		}
	}
	return c.closeErr
}

func (c *Context) DeleteSecContext() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dispose()
}
