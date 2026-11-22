package main

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/go-ldap/ldap/v3"

	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

// diagnosticLocal keeps synchronous work on the caller's stack. Use it for
// values that do not need explicit disposal when a canceled result is dropped.
func diagnosticLocal[T any](ctx context.Context, call func() (T, error)) (T, error) {
	var zero T
	if err := diagnosticContextError(ctx); err != nil {
		return zero, err
	}
	value, err := call()
	if joinedErr := errors.Join(err, diagnosticContextError(ctx)); joinedErr != nil {
		return zero, joinedErr
	}
	return value, nil
}

func loadDiagnosticKerberos(
	ctx context.Context,
	user, realm, keytabPath, configPath string,
	logger *log.Logger,
) (*diagnosticKerberos, error) {
	kt, err := diagnosticLocal(ctx, func() (*keytab.Keytab, error) {
		value, err := keytab.Load(keytabPath)
		if err != nil {
			return nil, fmt.Errorf("load keytab: %w", err)
		}
		return value, nil
	})
	if err != nil {
		return nil, err
	}
	cfg, err := diagnosticLocal(ctx, func() (*krbconfig.Config, error) {
		value, configErr := krbconfig.Load(configPath)
		if configErr != nil {
			return nil, fmt.Errorf("load krb5.conf: %w", configErr)
		}
		return value, nil
	})
	if err != nil {
		return nil, err
	}
	if contextErr := diagnosticContextError(ctx); contextErr != nil {
		return nil, contextErr
	}
	cl, err := newDiagnosticKerberos(user, realm, kt, cfg, logger)
	if cancelErr := diagnosticContextError(ctx); cancelErr != nil {
		if cl != nil {
			cl.Destroy()
		}
		return nil, errors.Join(err, cancelErr)
	}
	return cl, err
}

// diagnosticGSSBoundary adapts the context-free go-ldap callbacks for one bind.
type diagnosticGSSBoundary struct {
	ctx       context.Context // Only used synchronously by this bind.
	client    ldap.GSSAPIClient
	deleteErr error
}

type diagnosticGSSToken struct {
	token        []byte
	needContinue bool
}

// InitSecContext implements the legacy go-ldap callback without releasing a canceled token.
func (g *diagnosticGSSBoundary) InitSecContext(target string, input []byte) ([]byte, bool, error) {
	return checkedGSSToken(g.ctx, func() ([]byte, bool, error) { return g.client.InitSecContext(target, input) })
}

// InitSecContextWithOptions guards each initial or continuation token.
func (g *diagnosticGSSBoundary) InitSecContextWithOptions(
	target string, input []byte, opts []int,
) ([]byte, bool, error) {
	return checkedGSSToken(g.ctx, func() ([]byte, bool, error) {
		return g.client.InitSecContextWithOptions(target, input, opts)
	})
}

func checkedGSSToken(ctx context.Context, call func() ([]byte, bool, error)) ([]byte, bool, error) {
	result, err := diagnosticLocal(ctx, func() (diagnosticGSSToken, error) {
		token, more, err := call()
		return diagnosticGSSToken{token: token, needContinue: more}, err
	})
	return result.token, result.needContinue, err
}

// NegotiateSaslAuth guards the final SASL token before the LDAP exchange.
func (g *diagnosticGSSBoundary) NegotiateSaslAuth(token []byte, authzid string) ([]byte, error) {
	return diagnosticLocal(g.ctx, func() ([]byte, error) {
		return g.client.NegotiateSaslAuth(token, authzid)
	})
}

// DeleteSecContext records cleanup failure for the bind owner even after cancellation.
func (g *diagnosticGSSBoundary) DeleteSecContext() error {
	// go-ldap always defers this call but ignores its error. Do not gate cleanup.
	if err := g.client.DeleteSecContext(); err != nil {
		g.deleteErr = &diagnosticGSSCleanupError{err: err}
	}
	return g.deleteErr
}

type diagnosticGSSCleanupError struct{ err error }

func (e *diagnosticGSSCleanupError) Error() string {
	return "delete diagnostic GSSAPI context: " + e.err.Error()
}
func (e *diagnosticGSSCleanupError) Unwrap() error { return e.err }

func bindDiagnosticGSS(ctx context.Context, conn *ldap.Conn, client ldap.GSSAPIClient, spn string) error {
	boundary := diagnosticGSSBoundary{ctx: ctx, client: client, deleteErr: nil}
	err := conn.GSSAPIBind(&boundary, spn, "")
	return errors.Join(err, boundary.deleteErr, diagnosticContextError(ctx))
}
