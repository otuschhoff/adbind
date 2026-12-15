package automount

import (
	"errors"
	"fmt"
	"strings"

	"github.com/otuschhoff/ldap/v3"
)

// Server diagnostic strings are untrusted and may include map data.
type operationError struct {
	operation string
	cause     error
}

func (e *operationError) Error() string {
	if ldapError, ok := errors.AsType[*ldap.Error](e.cause); ok {
		return fmt.Sprintf("%s failed (LDAP result %d)", e.operation, ldapError.ResultCode)
	}
	return e.operation + " failed"
}
func (e *operationError) Unwrap() error { return e.cause }

type sourceError struct {
	dn    string
	cause error
}

func (e *sourceError) Error() string { return fmt.Sprintf("%v (source DN %q)", e.cause, e.dn) }
func (e *sourceError) Unwrap() error { return e.cause }

func sourceFailure(dn string, err error) error {
	var existing *sourceError
	if err == nil || errors.As(err, &existing) {
		return err
	}
	dn = strings.ToValidUTF8(dn[:min(len(dn), 512)], "?")
	return &sourceError{dn, err}
}
