package sspi

import (
	"bytes"
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/gokrb5/v9/iana/flags"
)

const (
	fresh = iota
	continuing
	established
	negotiated
	disposed
)

// Context owns a Kerberos security context and its negotiation state.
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

const (
	sspiContextTimeout = 5 * time.Second
	saslLayerMask      = byte(7)
	saslSizeHighShift  = 16
	saslSizeMidShift   = 8
	saslByteMask       = 255
	cfxFlagsMask       = byte(7)
)

// NewContext starts a context for target. A non-nil context must be deleted even if an error is returned.
func (c *Credential) NewContext(ctx context.Context, target string, bindings []byte) (*Context, error) {
	if err := validateTarget(target); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, sspiContextTimeout)
	value, err := c.newSession(ctx)
	if value == nil {
		cancel()
		return nil, err
	}
	return &Context{owned: value, ctx: ctx, cancel: cancel, target: target, principal: c.principal, bindings: bytes.Clone(bindings)}, err
}

// RequireConfidentiality requests sealed records before context initialization.
func (c *Context) RequireConfidentiality() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != fresh {
		return errors.New("SSPI confidentiality must be requested before context initialization")
	}
	c.confidential = true
	return nil
}

// InitSecContext advances the mutual Kerberos exchange, reporting whether more input is needed.
func (c *Context) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, input, []int{flags.APOptionMutualRequired})
}

// InitSecContextWithOptions advances the exchange, accepting only the mutual authentication option.
func (c *Context) InitSecContextWithOptions(target string, input []byte, options []int) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func(err error) ([]byte, bool, error) { return nil, false, c.fail(err) }
	if !strings.Contains(target, "@") && strings.Contains(c.target, "@") {
		target += "@" + strings.Split(c.target, "@")[1]
	}
	if err := c.validateInitStep(target, input, options); err != nil {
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
		if err != nil || !c.acceptsProof(&proof) {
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

// validateInitStep is called with c.mu held.
func (c *Context) validateInitStep(target string, input []byte, options []int) error {
	for _, option := range options {
		if option != flags.APOptionMutualRequired {
			return errors.New("SSPI only supports mutual Kerberos contexts")
		}
	}
	if c.owned == nil || target != c.target || len(input) > maxToken || c.steps >= 8 ||
		(c.state != fresh && c.state != continuing) ||
		(c.state == fresh && len(input) != 0) || (c.state == continuing && len(input) == 0) {
		return errors.New("invalid SSPI context target, state or continuation bound")
	}
	return nil
}

// acceptsProof is called with c.mu held.
func (c *Context) acceptsProof(proof *Attributes) bool {
	server, expectedRealm, _ := strings.Cut(c.target, "@")
	host, serverRealm, serverHasRealm := strings.Cut(proof.Server, "@")
	return strings.EqualFold(proof.Package, "Kerberos") &&
		strings.EqualFold(proof.Client, c.principal) &&
		strings.EqualFold(host, server) &&
		(!serverHasRealm || strings.EqualFold(serverRealm, expectedRealm)) &&
		!proof.Delegated && proof.Mutual && proof.Replay && proof.Sequence && proof.Integrity &&
		(!c.confidential || proof.Confidential) && proof.Expires.After(time.Now()) &&
		(proof.KeyBits == 128 || proof.KeyBits == 256) &&
		proof.Trailer > 0 && proof.Block >= 0 && proof.Trailer <= maxToken/2 && proof.Block <= maxToken/2
}

// Metadata returns the retained context proof without querying the provider.
func (c *Context) Metadata() Metadata {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.metadata
}

// NegotiateSaslAuth consumes the peer's SASL offer and returns the selected protection layer.
func (c *Context) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != established || !time.Now().Before(c.expiry) || authzid != "" ||
		len(input) == 0 || len(input) > maxToken || c.receiver > math.MaxUint32 || c.sender > math.MaxUint32 {
		return nil, c.fail(errors.New("invalid SSPI SASL state, offer or alternate authorization identity"))
	}
	if err := c.ctx.Err(); err != nil {
		return nil, c.fail(err)
	}
	offer, _, err := c.owned.Unwrap(input, uint32(c.receiver))
	defer clear(offer)
	if err != nil || len(offer) != 4 || offer[0]&^saslLayerMask != 0 {
		return nil, c.fail(errors.Join(err, errors.New("invalid SSPI SASL offer")))
	}
	c.receiver++
	layer := byte(1)
	selection := []byte{1, 0, 0, 0}
	if c.confidential {
		layer = 4
		c.sendLimit = min(int(offer[1])<<saslSizeHighShift|int(offer[2])<<saslSizeMidShift|int(offer[3]), maxToken)
		if c.sendLimit <= c.overhead {
			return nil, c.fail(errors.New("SSPI peer frame limit cannot carry a sealed message"))
		}
		selection = []byte{4, byte(maxToken >> saslSizeHighShift), byte((maxToken >> saslSizeMidShift) & saslByteMask), byte(maxToken & saslByteMask)}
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

// SealLimits returns the outbound plaintext and inbound token size limits for a sealed context.
func (c *Context) SealLimits() (int, int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != negotiated || !c.confidential {
		return 0, 0, errors.New("SSPI confidentiality is not negotiated")
	}
	return c.sendLimit - c.overhead, maxToken, nil
}

// Wrap seals an application message for the peer.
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

// Unwrap verifies and opens a sealed application token from the peer.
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

// DeleteSecContext disposes of the context, retaining the native owner if cleanup must be retried.
func (c *Context) DeleteSecContext() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dispose()
}
