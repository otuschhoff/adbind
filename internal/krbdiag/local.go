package krbdiag

import (
	"context"
	"errors"
	"fmt"
	"log"

	"github.com/otuschhoff/adbind/pkg/logging"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

func loadDiagnosticKerberos(
	ctx context.Context,
	appLogger *logging.Logger, user, realm, keytabPath, configPath string,
	logger *log.Logger,
) (*diagnosticKerberos, error) {
	if err := diagnosticContextError(ctx); err != nil {
		return nil, err
	}
	kt, keytabErr := keytab.Load(keytabPath)
	if keytabErr != nil {
		return nil, errors.Join(fmt.Errorf("load keytab: %w", keytabErr), diagnosticContextError(ctx))
	}
	if err := diagnosticContextError(ctx); err != nil {
		return nil, err
	}
	cfg, configErr := krbconfig.Load(configPath)
	if configErr != nil {
		return nil, errors.Join(fmt.Errorf("load krb5.conf: %w", configErr), diagnosticContextError(ctx))
	}
	if contextErr := diagnosticContextError(ctx); contextErr != nil {
		return nil, contextErr
	}
	cl, err := newDiagnosticKerberos(appLogger, user, realm, kt, cfg, logger)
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
	if err := diagnosticContextError(ctx); err != nil {
		return nil, false, err
	}
	token, more, err := call()
	if joinedErr := errors.Join(err, diagnosticContextError(ctx)); joinedErr != nil {
		return nil, false, joinedErr
	}
	return token, more, nil
}

// NegotiateSaslAuth guards the final SASL token before the LDAP exchange.
func (g *diagnosticGSSBoundary) NegotiateSaslAuth(token []byte, authzid string) ([]byte, error) {
	if err := diagnosticContextError(g.ctx); err != nil {
		return nil, err
	}
	output, err := g.client.NegotiateSaslAuth(token, authzid)
	if joinedErr := errors.Join(err, diagnosticContextError(g.ctx)); joinedErr != nil {
		return nil, joinedErr
	}
	return output, nil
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
	if conn == nil || client == nil {
		return errors.New("diagnostic GSSAPI bind requires a connection and client")
	}
	boundary := diagnosticGSSBoundary{ctx: ctx, client: client, deleteErr: nil}
	err := conn.GSSAPIBind(&boundary, spn, "")
	return errors.Join(err, boundary.deleteErr, diagnosticContextError(ctx))
}
