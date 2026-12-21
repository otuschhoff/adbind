// Package sspimachine implements the gated native Windows machine transport.
package sspimachine

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	"github.com/otuschhoff/adbind/pkg/ldaptransport"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
)

const (
	maxToken             = 1 << 20
	maxServiceNameLen    = 64
	maxDNSNameLen        = 253
	maxDNSLabelLen       = 63
	sspiAcquireTimeout   = 5 * time.Second
	maxSSPIExchangeSteps = 8
	sspiMinAESKeyBits    = 128
	sspiMaxAESKeyBits    = 256
	saslOfferBytes       = 4
	saslLayerNone        = byte(1)
	saslLayerConf        = byte(4)
	saslLayerMask        = byte(7)
)

// Options identifies the Windows domain, service account, DC, and required protection.
type Options struct {
	Domain, ServiceName, DC string
	Protection              string
}

// Identity records the machine and service identities confirmed by SSPI acquisition.
type Identity struct {
	Domain, FlatDomain, Computer, ServiceSID string
}

// Principal returns the Kerberos principal represented by the confirmed machine identity.
func (i Identity) Principal() string {
	return strings.ToUpper(i.Computer) + "$@" + strings.ToUpper(i.Domain)
}

func (i Identity) matches(principal string) bool {
	return strings.EqualFold(principal, i.Principal()) ||
		(i.FlatDomain != "" && strings.EqualFold(principal, i.FlatDomain+`\`+i.Computer+"$"))
}

type attributes struct {
	Package, Client, Server                                      string
	Mutual, Replay, Sequence, Integrity, Confidential, Delegated bool
	Trailer, Block                                               int
	KeyBits                                                      uint32
	Expires                                                      time.Time
}

type session interface {
	initialize(context.Context, string, []byte, []byte, bool) ([]byte, bool, error)
	attributes(context.Context) (attributes, error)
	wrap([]byte, bool, uint32) ([]byte, error)
	unwrap([]byte, uint32) ([]byte, bool, error)
	close() error
}

type sessionPointer[T any] interface {
	*T
	session
}

type provider[S session] interface {
	acquire(context.Context, Options) (S, Identity, error)
}

type state uint8

const (
	fresh state = iota
	continuing
	established
	selected
	negotiated
	disposed
)

// Client owns a bounded native SSPI context and its SASL sealing state.
type Client struct {
	mu                    sync.Mutex
	session               session
	identity              Identity
	options               Options
	ctx                   context.Context
	cancel                context.CancelFunc
	bindings              []byte
	state                 state
	confidential          bool
	steps                 int
	overhead              int
	sendLimit             int
	sender                uint64
	receiver              uint64
	expires               time.Time
	closeErr              error
	objectSID, objectGUID string
}

var _ ldaptransport.MachineClient = (*Client)(nil)

// New remains fail-closed until actual-identity W19 qualification is recorded.
// There is deliberately no runtime flag that bypasses this release gate.
func New(ctx context.Context, opts Options, _ *tls.ConnectionState) (*Client, error) {
	if ctx == nil {
		return nil, errors.New("SSPI client requires a context")
	}
	if err := validateOptions(opts); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start SSPI client: %w", err)
	}
	return nil, credentialbackend.ErrUnavailable
}

func validateOptions(opts Options) error {
	if !dnsName(opts.Domain) || !dnsName(opts.DC) {
		return errors.New("SSPI requires canonical domain and pinned DC DNS names")
	}
	if opts.ServiceName == "" || len(opts.ServiceName) > maxServiceNameLen {
		return errors.New("SSPI requires an explicit virtual service account")
	}
	for _, char := range opts.ServiceName {
		switch {
		case char >= 'a' && char <= 'z', char >= 'A' && char <= 'Z', char >= '0' && char <= '9', char == '-', char == '_':
		default:
			return errors.New("SSPI service name contains invalid characters")
		}
	}
	if opts.Protection != "tls" && opts.Protection != "gss_seal" {
		return errors.New("SSPI requires verified TLS or GSS confidentiality")
	}
	return nil
}

func dnsName(name string) bool {
	if len(name) == 0 || len(name) > maxDNSNameLen || name != strings.ToLower(name) || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > maxDNSLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			switch {
			case char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-':
			default:
				return false
			}
		}
	}
	return true
}

func acquire[T any, S sessionPointer[T]](ctx context.Context, opts Options, tlsState *tls.ConnectionState, source provider[S]) (*Client, error) {
	if ctx == nil {
		return nil, errors.New("SSPI acquisition requires a context")
	}
	if validateErr := validateOptions(opts); validateErr != nil {
		return nil, validateErr
	}
	binding, err := machineBindings(opts, tlsState)
	if err != nil {
		return nil, err
	}
	defer clear(binding)
	bounded, cancel := context.WithTimeout(ctx, sspiAcquireTimeout)
	owned := false
	defer func() {
		if !owned {
			cancel()
		}
	}()
	client, err := acquireBounded(bounded, cancel, opts, binding, source)
	owned = err == nil
	return client, err
}

func machineBindings(opts Options, tlsState *tls.ConnectionState) ([]byte, error) {
	if opts.Protection == "tls" {
		return channelBindings(tlsState, opts.DC)
	}
	if tlsState != nil {
		return nil, errors.New("SSPI GSS sealing cannot be layered over TLS")
	}
	return nil, nil
}

func acquireBounded[T any, S sessionPointer[T]](
	bounded context.Context, cancel context.CancelFunc, opts Options, binding []byte, source provider[S],
) (*Client, error) {
	if boundedErr := bounded.Err(); boundedErr != nil {
		return nil, fmt.Errorf("start SSPI machine credential acquisition: %w", boundedErr)
	}
	native, identity, err := source.acquire(bounded, opts)
	if err != nil {
		if native != nil {
			err = errors.Join(err, native.close())
		}
		return nil, err
	}
	if native == nil {
		return nil, errors.New("SSPI provider returned no credential owner")
	}
	fail := func(err error) (*Client, error) { return nil, errors.Join(err, native.close()) }
	if err := bounded.Err(); err != nil {
		return fail(err)
	}
	if identity.Domain != opts.Domain || identity.Computer == "" || strings.ContainsAny(identity.Computer, "$@\\/\x00\r\n") ||
		identity.ServiceSID == "" {
		return fail(errors.New("SSPI provider did not confirm the intended machine and service identity"))
	}
	return &Client{session: native, identity: identity, options: opts, ctx: bounded, cancel: cancel, bindings: bytes.Clone(binding)}, nil
}

// RequireConfidentiality requests GSS confidentiality before context initialization.
func (c *Client) RequireConfidentiality() error {
	if c == nil {
		return errors.New("SSPI client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != fresh || c.options.Protection != "gss_seal" {
		return errors.New("SSPI confidentiality must be requested before a GSS-only context starts")
	}
	c.confidential = true
	return nil
}

// InitSecContext performs one mutual Kerberos SSPI token exchange step.
func (c *Client) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return c.InitSecContextWithOptions(target, input, []int{flags.APOptionMutualRequired})
}

// InitSecContextWithOptions performs a bounded token exchange with explicit mutual-auth options.
func (c *Client) InitSecContextWithOptions(target string, input []byte, options []int) ([]byte, bool, error) {
	if c == nil {
		return nil, false, errors.New("SSPI client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	fail := func(err error) ([]byte, bool, error) { return nil, false, c.fail(err) }
	if err := c.validateContextStep(target, input, options); err != nil {
		return fail(err)
	}
	if err := c.ctx.Err(); err != nil {
		return fail(err)
	}
	output, more, err := c.session.initialize(c.ctx, target, input, c.bindings, c.confidential)
	c.steps++
	if err != nil {
		clear(output)
		return fail(err)
	}
	if err := c.ctx.Err(); err != nil {
		clear(output)
		return fail(err)
	}
	if len(output) > maxToken || (more && len(output) == 0) || (c.state == fresh && !more) {
		clear(output)
		return fail(errors.New("SSPI did not perform a bounded mutual token exchange"))
	}
	c.state = continuing
	if !more {
		if err := c.establishContext(); err != nil {
			clear(output)
			return fail(err)
		}
	}
	return output, more, nil
}

// validateContextStep and establishContext require c.mu to be held.
func (c *Client) validateContextStep(target string, input []byte, options []int) error {
	if c.session == nil || c.ctx == nil {
		return errors.New("SSPI context has no acquired credential owner")
	}
	expected := "ldap/" + c.options.DC + "@" + strings.ToUpper(c.options.Domain)
	for _, option := range options {
		if option != flags.APOptionMutualRequired {
			return errors.New("SSPI accepts only explicitly mutual Kerberos contexts")
		}
	}
	if len(options) == 0 || target != expected || len(input) > maxToken || c.steps >= maxSSPIExchangeSteps ||
		(c.state != fresh && c.state != continuing) || (c.state == fresh && len(input) != 0) ||
		(c.state == continuing && len(input) == 0) || (c.options.Protection == "gss_seal" && !c.confidential) {
		return errors.New("invalid SSPI target, options, token, state or continuation limit")
	}
	return nil
}

func (c *Client) establishContext() error {
	proof, err := c.session.attributes(c.ctx)
	if err != nil {
		return err
	}
	if err := c.ctx.Err(); err != nil {
		return fmt.Errorf("verify SSPI context attributes: %w", err)
	}
	server := strings.TrimSuffix(strings.ToLower(proof.Server), "@"+c.options.Domain)
	if !strings.EqualFold(proof.Package, "Kerberos") || !c.identity.matches(proof.Client) ||
		server != "ldap/"+c.options.DC || proof.Delegated || !proof.Mutual || !proof.Replay || !proof.Sequence || !proof.Integrity ||
		(c.confidential && !proof.Confidential) || !proof.Expires.After(time.Now()) ||
		(proof.KeyBits != sspiMinAESKeyBits && proof.KeyBits != sspiMaxAESKeyBits) ||
		proof.Trailer <= 0 || proof.Block < 0 || proof.Trailer > maxToken/2 || proof.Block > maxToken/2 {
		return errors.New("SSPI context did not prove Kerberos machine identity, mutual target and required protection")
	}
	c.expires, c.overhead, c.state = proof.Expires, proof.Trailer+proof.Block, established
	return nil
}

// NegotiateSaslAuth selects the required SASL protection layer from a server offer.
func (c *Client) NegotiateSaslAuth(input []byte, authzid string) ([]byte, error) {
	if c == nil {
		return nil, errors.New("SSPI client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != established || !time.Now().Before(c.expires) || authzid != "" || len(input) == 0 || len(input) > maxToken {
		return nil, c.fail(errors.New("invalid SSPI SASL offer, state or alternate authorization identity"))
	}
	if err := c.ctx.Err(); err != nil {
		return nil, c.fail(err)
	}
	if c.receiver > uint64(^uint32(0)) {
		return nil, c.fail(errors.New("SSPI receive sequence exceeds protocol range"))
	}
	offer, _, err := c.session.unwrap(input, uint32(c.receiver))
	defer clear(offer)
	if err != nil {
		return nil, c.fail(err)
	}
	c.receiver++
	selection, err := c.selectSaslLayer(offer)
	if err != nil {
		return nil, c.fail(err)
	}
	if c.sender > uint64(^uint32(0)) {
		return nil, c.fail(errors.New("SSPI send sequence exceeds protocol range"))
	}
	output, err := c.session.wrap(selection[:], false, uint32(c.sender))
	if err != nil {
		clear(output)
		return nil, c.fail(err)
	}
	c.sender++
	if err := c.ctx.Err(); err != nil || len(output) == 0 || len(output) > maxToken {
		clear(output)
		return nil, c.fail(errors.Join(err, errors.New("SSPI SASL selection failed or exceeded its bounds")))
	}
	c.state = selected
	clear(c.bindings)
	c.bindings = nil
	return output, nil
}

func (c *Client) selectSaslLayer(offer []byte) ([saslOfferBytes]byte, error) {
	if len(offer) != saslOfferBytes || offer[0]&^saslLayerMask != 0 {
		return [saslOfferBytes]byte{}, errors.New("SSPI SASL security-layer offer is malformed")
	}
	layer := saslLayerNone
	selection := [saslOfferBytes]byte{saslLayerNone, 0, 0, 0}
	if c.confidential {
		layer = saslLayerConf
		peerLimit := int(offer[1])<<16 | int(offer[2])<<8 | int(offer[3])
		c.sendLimit = min(peerLimit, maxToken)
		if c.sendLimit <= c.overhead {
			return [saslOfferBytes]byte{}, errors.New("SSPI peer confidentiality frame limit is unusable")
		}
		selection = [saslOfferBytes]byte{saslLayerConf, byte(maxToken >> 16), byte((maxToken >> 8) & 255), byte(maxToken & 255)}
	}
	if offer[0]&layer == 0 {
		return [saslOfferBytes]byte{}, errors.New("SSPI server did not offer the required SASL protection layer")
	}
	return selection, nil
}

// ConfirmBind completes SASL negotiation and marks the bind as protected.
func (c *Client) ConfirmBind() error {
	if c == nil {
		return errors.New("SSPI client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != selected || !time.Now().Before(c.expires) {
		return c.fail(errors.New("SSPI bind cannot be confirmed before a valid security-layer selection"))
	}
	if err := c.ctx.Err(); err != nil {
		return c.fail(err)
	}
	c.state = negotiated
	c.cancel()
	return nil
}

// SealLimits returns the negotiated send and receive confidentiality payload limits.
func (c *Client) SealLimits() (int, int, error) {
	if c == nil {
		return 0, 0, errors.New("SSPI client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != negotiated || !c.confidential {
		return 0, 0, errors.New("SSPI confidentiality is not negotiated")
	}
	return c.sendLimit - c.overhead, maxToken, nil
}

// Wrap encrypts and integrity-protects a message within negotiated bounds.
func (c *Client) Wrap(message []byte) ([]byte, error) {
	if c == nil {
		return nil, errors.New("SSPI client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil || c.state != negotiated || !c.confidential || !time.Now().Before(c.expires) || c.sender > math.MaxUint32 ||
		len(message) == 0 || len(message) > c.sendLimit-c.overhead {
		return nil, c.fail(errors.New("invalid or expired SSPI confidentiality context, payload or sender sequence"))
	}
	output, err := c.session.wrap(message, true, uint32(c.sender))
	if err != nil || len(output) == 0 || len(output) > c.sendLimit {
		clear(output)
		return nil, c.fail(errors.Join(err, errors.New("SSPI message encryption failed or exceeded peer bounds")))
	}
	c.sender++
	return output, nil
}

// Unwrap verifies and decrypts a message while enforcing negotiated bounds.
func (c *Client) Unwrap(token []byte) ([]byte, error) {
	if c == nil {
		return nil, errors.New("SSPI client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil || c.state != negotiated || !c.confidential || !time.Now().Before(c.expires) || c.receiver > math.MaxUint32 ||
		len(token) == 0 || len(token) > maxToken {
		return nil, c.fail(errors.New("invalid or expired SSPI confidentiality context, token or receiver sequence"))
	}
	message, confidential, err := c.session.unwrap(token, uint32(c.receiver))
	if err != nil || !confidential || len(message) == 0 || len(message) > maxToken {
		clear(message)
		return nil, c.fail(errors.Join(err, errors.New("SSPI message did not verify confidentiality and sequence")))
	}
	c.receiver++
	return message, nil
}

func (c *Client) fail(err error) error {
	return errors.Join(err, c.dispose())
}

func (c *Client) dispose() error {
	if c.state == disposed {
		return c.closeErr
	}
	c.state = disposed
	if c.cancel != nil {
		c.cancel()
	}
	clear(c.bindings)
	c.bindings = nil
	if c.session == nil {
		c.closeErr = errors.New("SSPI context has no acquired credential owner")
		return c.closeErr
	}
	c.closeErr = c.session.close()
	return c.closeErr
}

// DeleteSecContext releases the native SSPI credential context.
func (c *Client) DeleteSecContext() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dispose()
}

// Identity returns the machine identity proven by the completed protected bind.
func (c *Client) Identity() (credentialbackend.Identity, error) {
	if c == nil {
		return credentialbackend.Identity{}, errors.New("SSPI client is nil")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state != negotiated || c.objectSID == "" || c.objectGUID == "" {
		return credentialbackend.Identity{}, errors.New("SSPI machine identity is not verified by a completed protected bind")
	}
	if !time.Now().Before(c.expires) {
		return credentialbackend.Identity{}, c.fail(errors.New("SSPI machine identity has expired"))
	}
	return credentialbackend.Identity{
		Backend: credentialbackend.SSPI, Principal: c.identity.Principal(),
		ObjectSID: c.objectSID, ObjectGUID: c.objectGUID,
	}, nil
}

func (c *Client) String() string {
	return fmt.Sprintf("SSPI machine context (%s)", c.options.Protection)
}
