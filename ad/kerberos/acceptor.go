package kerberos

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/keytabfile"
	"github.com/otuschhoff/adbind/ad/kerberos/gssapi"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

// AcceptorOptions configures a server-side Kerberos GSSAPI [Acceptor].
type AcceptorOptions struct {
	// Keytab is the path to the private service keytab file (0600 on Unix).
	Keytab string
	// ServicePrincipal optionally restricts accepted service tickets to this
	// SPN (for example, "smtp/mail.example.com" or "HTTP/api.example.com@EXAMPLE.COM").
	ServicePrincipal string
	// ClockSkew is the maximum allowed clock difference for tickets and
	// authenticators (defaults to 5 minutes when zero).
	ClockSkew time.Duration
}

// AcceptorSession handles one client's GSSAPI mutual-authentication and
// RFC 4752 SASL security-layer exchange.
type AcceptorSession interface {
	Accept(token []byte) (reply []byte, established bool, err error)
	NegotiateSASL(input []byte) (output []byte, principal, realm string, err error)
	Close() error
}

// Acceptor owns a private service keytab and creates concurrent-safe
// [AcceptorSession] instances for server-side GSSAPI authentication.
// Call [Acceptor.Close] when done to erase keytab key material.
type Acceptor struct {
	mu               sync.RWMutex
	closed           bool
	keytab           *keytab.Keytab
	servicePrincipal string
	clockSkew        time.Duration
}

// NewAcceptor loads and validates opts.Keytab via hardened private-file checks
// and returns a server-side GSSAPI [Acceptor].
func NewAcceptor(opts AcceptorOptions) (*Acceptor, error) {
	path := strings.TrimSpace(opts.Keytab)
	if path == "" {
		return nil, errors.New("GSSAPI acceptor requires a Keytab path")
	}
	if opts.ClockSkew < 0 {
		return nil, errors.New("GSSAPI acceptor ClockSkew must be non-negative")
	}
	spn := strings.TrimSpace(opts.ServicePrincipal)
	if spn != "" {
		var err error
		spn, err = ValidateSPN(spn)
		if err != nil {
			return nil, err
		}
	}
	kt, err := keytabfile.Load(path)
	if err != nil {
		return nil, fmt.Errorf("load GSSAPI acceptor keytab: %w", err)
	}
	return &Acceptor{
		keytab:           kt,
		servicePrincipal: spn,
		clockSkew:        opts.ClockSkew,
	}, nil
}

// NewSession creates a per-connection [AcceptorSession]. It fails with
// [ErrClosed] if a has been closed.
//
//nolint:ireturn // AcceptorSession is the public per-connection GSSAPI acceptor contract.
func (a *Acceptor) NewSession(ctx context.Context, _ *tls.ConnectionState) (AcceptorSession, error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, fmt.Errorf("new GSSAPI acceptor session: %w", ctx.Err())
	}
	a.mu.RLock()
	if a.closed || a.keytab == nil {
		a.mu.RUnlock()
		return nil, ErrClosed
	}
	spn := a.servicePrincipal
	skew := a.clockSkew
	a.mu.RUnlock()

	session, err := gssapi.NewAcceptorWithDecryptor(a.decryptTicket, spn, skew)
	if err != nil {
		return nil, fmt.Errorf("new GSSAPI acceptor session: %w", err)
	}
	return session, nil
}

func (a *Acceptor) decryptTicket(ticket *messages.Ticket) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	if a.closed || a.keytab == nil {
		return ErrClosed
	}
	if err := ticket.DecryptEncPart(a.keytab, nil); err != nil {
		return fmt.Errorf("decrypt ticket with acceptor keytab: %w", err)
	}
	return nil
}

// Close erases the loaded keytab key material and rejects future NewSession calls.
func (a *Acceptor) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	a.closed = true
	keytabfile.Erase(a.keytab)
	a.keytab = nil
	return nil
}
