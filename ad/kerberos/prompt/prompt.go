// Package prompt provides interactive controlling-terminal (/dev/tty) Kerberos
// password prompting for CLI tools. It is an opt-in leaf package that performs
// no credential storage or network I/O; callers own authentication, retry
// loops, and zeroing the returned password slice with clear(password).
package prompt

import (
	"context"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"
)

var (
	// ErrNoTerminal indicates that /dev/tty could not be opened, is not in the
	// foreground process group, or the current platform is unsupported.
	ErrNoTerminal = errors.New("controlling terminal unavailable")
	// ErrEmptyPassword indicates that the user submitted an empty password for
	// an expected or explicitly entered principal.
	ErrEmptyPassword = errors.New("no password entered")
	// ErrInvalidUsername indicates that the user entered an invalid username.
	ErrInvalidUsername = errors.New("invalid username")
)

// PasswordRequest configures one interactive Kerberos password prompt.
type PasswordRequest struct {
	// Domain is the AD DNS domain (e.g. "example.com"); the Kerberos realm is
	// derived as strings.ToUpper(Domain) when ExpectedPrincipal is empty.
	Domain string
	// ExpectedPrincipal, when non-empty, prompts directly for this principal
	// without allowing username switching.
	ExpectedPrincipal string
	// DefaultUsername is an optional pre-selected username offered when
	// ExpectedPrincipal is empty. If empty, os/user.Current().Username is used.
	DefaultUsername string
	// PersistTGT indicates whether the caller intends to persist the acquired
	// TGT. When false and Attempt <= 1, a notice is printed informing the user
	// that the sign-in will not save a Kerberos ticket.
	PersistTGT bool
	// Attempt is the 1-based attempt number. Values > 1 print a retry notice.
	Attempt int
	// MaxAttempts is the optional total attempts displayed in the retry notice
	// as "(Attempt/MaxAttempts)" when > 0.
	MaxAttempts int
}

// ValidUsername reports whether username is a valid bare Kerberos account
// username (non-empty valid UTF-8, no whitespace, control, or Unicode format
// characters, and none of '@', '/', or '\').
func ValidUsername(username string) bool {
	return username != "" &&
		utf8.ValidString(username) &&
		!strings.ContainsAny(username, `@\/`) &&
		!strings.ContainsFunc(username, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf)
		})
}

// Password reads a principal ("user@REALM") and no-echo password bytes from
// the controlling terminal (/dev/tty). Callers should zero the returned
// password slice with clear(password) when done.
func Password(ctx context.Context, req PasswordRequest) (string, []byte, error) {
	if ctx == nil {
		return "", nil, errors.New("prompt requires a non-nil context")
	}
	if err := ctx.Err(); err != nil {
		return "", nil, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	if req.ExpectedPrincipal == "" && strings.TrimSpace(req.Domain) == "" {
		return "", nil, errors.New("prompt requires Domain or ExpectedPrincipal")
	}
	return readTerminalPassword(ctx, req)
}
