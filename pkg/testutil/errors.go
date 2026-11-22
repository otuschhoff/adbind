package testutil

import (
	"fmt"
)

// Custom error types for testing

// Krb5Error represents a Kerberos error
type Krb5Error struct {
	Msg string
}

func (e Krb5Error) Error() string {
	return fmt.Sprintf("krb5: %s", e.Msg)
}

// LDAPError represents an LDAP error
type LDAPError struct {
	Code int
	Msg  string
}

func (e LDAPError) Error() string {
	return fmt.Sprintf("ldap error %d: %s", e.Code, e.Msg)
}

// Standard test errors
var (
	ErrNotFound           = LDAPError{Code: 32, Msg: "object not found"}
	ErrInvalidCredentials = LDAPError{Code: 49, Msg: "invalid credentials"}
	ErrUnavailable        = LDAPError{Code: 52, Msg: "service unavailable"}
	ErrTimeLimitExceeded  = LDAPError{Code: 3, Msg: "time limit exceeded"}
)

// TestError is a simple test error
type TestError struct {
	Message string
}

func (e TestError) Error() string {
	return e.Message
}

// NewTestError returns a TestError whose Error method returns msg unchanged.
func NewTestError(msg string) error {
	return TestError{Message: msg}
}
