package kerberos

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/sspi"
)

// SSPIProtection is the identity and protection negotiated by a native SSPI exchange.
type SSPIProtection struct {
	Package, Client, Server                                      string
	Mutual, Replay, Sequence, Integrity, Confidential, Delegated bool
	Trailer, Block                                               int
	KeyBits                                                      uint32
	Expires                                                      time.Time
}

// SSPIExchange owns the Windows Kerberos credential and context for one
// caller-managed protocol exchange. It does not dial, validate the peer's
// identity, or serialize calls. Callers must do those things and must not
// copy an exchange. Prefer Credentials for SDK-managed authentication.
type SSPIExchange struct {
	session *sspi.Session
}

// OpenSSPIExchange acquires outbound Kerberos credentials for the current
// process on Windows. It refuses thread impersonation. Callers performing
// their own token checks must keep the thread locked across both operations.
// If an exchange is returned with an error it still requires Close.
func OpenSSPIExchange(ctx context.Context) (*SSPIExchange, error) {
	if ctx == nil {
		return nil, errors.New("SSPI acquisition requires a context")
	}
	session, err := sspi.Acquire(ctx)
	if session == nil {
		return nil, err //nolint:wrapcheck // Preserve the original native or context error.
	}
	return &SSPIExchange{session: session}, err //nolint:wrapcheck // Preserve ownership on post-acquisition cancellation.
}

// Initialize advances the handshake with a service name, peer token, and
// optional pre-encoded channel bindings. The second result reports whether
// the caller should continue negotiating.
func (e *SSPIExchange) Initialize(
	ctx context.Context,
	target string,
	input, bindings []byte,
	confidential bool,
) ([]byte, bool, error) {
	if e.Closed() || ctx == nil {
		return nil, false, errors.New("SSPI initialization requires an open exchange and context")
	}
	return e.session.Initialize(ctx, target, input, bindings, confidential) //nolint:wrapcheck // Preserve native and cancellation errors.
}

// Protection reports the negotiated identity and context protections.
func (e *SSPIExchange) Protection(ctx context.Context) (SSPIProtection, error) {
	if e.Closed() || ctx == nil {
		return SSPIProtection{}, errors.New("SSPI protection requires an open exchange and context")
	}
	value, err := e.session.Attributes(ctx)
	return SSPIProtection{
		Package: value.Package, Client: value.Client, Server: value.Server,
		Mutual: value.Mutual, Replay: value.Replay, Sequence: value.Sequence,
		Integrity: value.Integrity, Confidential: value.Confidential, Delegated: value.Delegated,
		Trailer: value.Trailer, Block: value.Block, KeyBits: value.KeyBits, Expires: value.Expires,
	}, err //nolint:wrapcheck // Preserve native and cancellation errors.
}

// Wrap protects one record using the caller's outbound sequence number.
func (e *SSPIExchange) Wrap(body []byte, confidential bool, sequence uint32) ([]byte, error) {
	if e.Closed() {
		return nil, errors.New("SSPI record protection requires an open exchange")
	}
	return e.session.Wrap(body, confidential, sequence)
}

// Unwrap verifies one record using the caller's inbound sequence number
// and reports whether it was encrypted.
func (e *SSPIExchange) Unwrap(body []byte, sequence uint32) ([]byte, bool, error) {
	if e.Closed() {
		return nil, false, errors.New("SSPI record verification requires an open exchange")
	}
	return e.session.Unwrap(body, sequence) //nolint:wrapcheck // Preserve the native record failure.
}

// Close releases the native handles. A failed release can be retried.
func (e *SSPIExchange) Close() error {
	if e.Closed() {
		return nil
	}
	if err := e.session.Close(); err != nil {
		return fmt.Errorf("close SSPI exchange: %w", err)
	}
	return nil
}

// Closed reports whether no native handles remain owned.
func (e *SSPIExchange) Closed() bool {
	return e == nil || e.session == nil || e.session.Closed()
}

// SSPIStatus extracts the stage and Windows status from a native SSPI error.
func SSPIStatus(err error) (string, uint32, bool) {
	return sspi.NativeFailure(err)
}
