package kerberos

import (
	"context"
	"encoding/asn1"
	"errors"
	"fmt"
	"sync"

	"github.com/otuschhoff/adbind/ad/internal/credential"
	"github.com/otuschhoff/gokrb5/v9/client"
	krb5gssapi "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

const spnegoSessionKeyLen = 16

// SPNEGOContext is a scoped SPNEGO-framed DCE-style Kerberos security context
// suitable for SMB2/3 session setup. Its method set satisfies standard SMB2
// initiator interfaces without importing any SMB library.
//
// Callers must call [SPNEGOContext.Delete] when session setup finishes or
// fails so the retained credential reference and key material are released.
type SPNEGOContext struct {
	mu           sync.Mutex
	spnego       *spnego.SPNEGO
	initialToken []byte
	release      func()
	deleted      bool
}

// NewSPNEGOContext creates an application-owned SPNEGO-framed DCE-style
// Kerberos context for service (for example "cifs/dc01.example.com").
// The service ticket is acquired immediately using ctx through the lease's
// bounded KDC routing and credential cache.
func (lease *Lease) NewSPNEGOContext(ctx context.Context, service string) (*SPNEGOContext, error) {
	if lease != nil && lease.native != nil {
		return nil, errors.New("native Windows SSPI SPNEGO context is not supported for SMB; use software Kerberos credentials")
	}
	if lease == nil || lease.value == nil || ctx == nil {
		return nil, errors.New("invalid Kerberos lease operation")
	}
	ctx, finish, err := lease.owner.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer finish()

	held, err := lease.value.Retain()
	if err != nil {
		return nil, fmt.Errorf("retain Kerberos credential lease: %w", err)
	}
	transfer := false
	defer func() {
		if !transfer {
			held.Release()
		}
	}()

	lease.owner.mu.Lock()
	closed, current := lease.owner.closed, lease.owner.generation == lease.generation
	lease.owner.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}
	if !current {
		return nil, ErrCredentialsChanged
	}

	_, key, _, _, err := lease.softwareServiceTicket(ctx, held, service)
	defer clear(key.KeyValue)
	if err != nil {
		if errors.Is(err, credential.ErrTicketCapacity) {
			err = errors.Join(ErrCapacity, err)
		}
		return nil, err
	}

	initiator, initBytes, err := initSPNEGOToken(ctx, held, service)
	if err != nil {
		return nil, err
	}

	transfer = true
	return &SPNEGOContext{
		spnego:       initiator,
		initialToken: initBytes,
		release:      held.Release,
	}, nil
}

func initSPNEGOToken(ctx context.Context, held *credential.Lease, service string) (*spnego.SPNEGO, []byte, error) {
	request, _ := credential.SplitSPNRealm(service)
	var initiator *spnego.SPNEGO
	var initBytes []byte
	useErr := held.Use(ctx, func(cl *client.Client) error {
		opts := spnego.KRB5TokenAPREQOptions{
			SPNEGOFramedDCE: true,
			GSSAPIFlags: []int{
				krb5gssapi.ContextFlagMutual,
				krb5gssapi.ContextFlagInteg,
				krb5gssapi.ContextFlagReplay,
				krb5gssapi.ContextFlagSequence,
				krb5gssapi.ContextFlagDCEStyle,
			},
		}
		s := spnego.NewInitiatorWithOptions(cl, request, opts)
		tok, initErr := s.InitSecContextContext(ctx)
		if initErr != nil {
			return fmt.Errorf("init SPNEGO context for %s: %w", request, initErr)
		}
		raw, marshalErr := tok.Marshal()
		if marshalErr != nil {
			return fmt.Errorf("marshal SPNEGO initial token for %s: %w", request, marshalErr)
		}
		initiator = s
		initBytes = raw
		return nil
	})
	if useErr != nil {
		return nil, nil, fmt.Errorf("acquire SPNEGO initial token for %s: %w", request, useErr)
	}
	return initiator, initBytes, nil
}

// OID returns the SPNEGO GSS-API object identifier.
func (c *SPNEGOContext) OID() asn1.ObjectIdentifier {
	return krb5gssapi.OIDSPNEGO.OID()
}

// InitSecContext returns the initial SPNEGO NegTokenInit bytes.
func (c *SPNEGOContext) InitSecContext() ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deleted || c.spnego == nil || len(c.initialToken) == 0 {
		return nil, errors.New("SPNEGO context is deleted or uninitialized")
	}
	out := append([]byte(nil), c.initialToken...)
	return out, nil
}

// AcceptSecContext processes the server's SPNEGO NegTokenResp and returns the
// follow-up DCE-style response token, if any.
func (c *SPNEGOContext) AcceptSecContext(input []byte) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deleted || c.spnego == nil {
		return nil, errors.New("SPNEGO context is deleted or uninitialized")
	}
	var token spnego.SPNEGOToken
	if err := token.Unmarshal(input); err != nil {
		return nil, fmt.Errorf("unmarshal SPNEGO response: %w", err)
	}
	ok, _, status := c.spnego.ContinueSecContext(&token)
	if !ok && status.Code != krb5gssapi.StatusContinueNeeded {
		return nil, fmt.Errorf("continue SPNEGO context: %w", status)
	}
	if resp := c.spnego.ResponseToken(); resp != nil {
		raw, err := resp.Marshal()
		if err != nil {
			return nil, fmt.Errorf("marshal SPNEGO response token: %w", err)
		}
		return raw, nil
	}
	return nil, nil
}

// Sum computes a GSS-API MIC over payload using the negotiated security context.
func (c *SPNEGOContext) Sum(payload []byte) []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deleted || c.spnego == nil {
		return nil
	}
	secCtx := c.spnego.SecurityContext()
	if secCtx == nil {
		return nil
	}
	mic, err := secCtx.GetMIC(payload)
	if err != nil {
		return nil
	}
	return mic
}

// SessionKey returns the 16-byte SMB2/3 session key derived from the
// negotiated Kerberos subkey (truncated or right-padded with zeros per
// MS-SMB2 §3.2.5.3.1).
func (c *SPNEGOContext) SessionKey() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deleted || c.spnego == nil {
		return nil
	}
	key, ok := c.spnego.SessionKey()
	if !ok || len(key.KeyValue) == 0 {
		return nil
	}
	out := make([]byte, spnegoSessionKeyLen)
	copy(out, key.KeyValue)
	return out
}

// Delete releases the retained credential lease and clears buffered token bytes.
func (c *SPNEGOContext) Delete() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.deleted {
		return nil
	}
	c.deleted = true
	clear(c.initialToken)
	c.initialToken = nil
	c.spnego = nil
	if release := c.release; release != nil {
		c.release = nil
		release()
	}
	return nil
}
