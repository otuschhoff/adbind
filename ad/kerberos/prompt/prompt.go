// Package prompt provides interactive controlling-terminal Kerberos password
// prompting for CLI tools on Linux, macOS, and Windows. It is an opt-in leaf
// package that performs no credential storage or network I/O; callers own
// authentication, retry loops, and zeroing the returned password slice with
// clear(password).
package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/user"
	"strings"
	"unicode"
	"unicode/utf8"
)

const terminalLineLimit = 4096

var (
	// ErrNoTerminal indicates that the controlling terminal (/dev/tty on Unix
	// or CONIN$/CONOUT$ on Windows) could not be opened, is not an interactive
	// terminal/foreground TTY, or the current platform is unsupported.
	ErrNoTerminal = errors.New("controlling terminal unavailable")
	// ErrEmptyPassword indicates that the user submitted an empty password for
	// an expected or explicitly entered principal.
	ErrEmptyPassword = errors.New("no password entered")
	// ErrInvalidUsername indicates that the user entered an invalid username
	// or a principal whose realm does not match the target realm.
	ErrInvalidUsername = errors.New("invalid username")

	errLineLimitExceeded = errors.New("input exceeds the terminal line limit")
)

// Terminal represents an interactive terminal used for writing prompts/notices
// and reading usernames and no-echo passwords.
type Terminal interface {
	io.Reader
	io.Writer
	// ReadPassword reads a single password line without echo, honoring ctx
	// cancellation. Implementations should restore terminal state and emit a
	// trailing newline before returning. Returning an empty slice with a nil
	// error indicates an empty submission (or Escape to switch username).
	ReadPassword(ctx context.Context) ([]byte, error)
	io.Closer
}

// contextTerminal is an optional internal interface implemented by platform
// terminals to honor ctx cancellation on prompt writes and username line reads
// and to disable terminal echo before writing password labels.
type contextTerminal interface {
	writeContext(ctx context.Context, p []byte) error
	readLineContext(ctx context.Context) ([]byte, error)
	readPasswordWithLabel(ctx context.Context, label string, onPrompt func()) ([]byte, error)
}

// PasswordRequest configures one interactive Kerberos password prompt.
type PasswordRequest struct {
	// Domain is the AD DNS domain (e.g. "example.com"). When Realm and
	// ExpectedPrincipal are both empty, the Kerberos realm is derived as
	// strings.ToUpper(strings.TrimSpace(Domain)).
	Domain string
	// Realm is an explicit Kerberos realm (e.g. "EXAMPLE.COM"). When non-empty,
	// strings.ToUpper(strings.TrimSpace(Realm)) is used instead of deriving the
	// realm from Domain, and Domain may be empty.
	Realm string
	// ExpectedPrincipal, when non-empty, prompts directly for this principal
	// without allowing username switching.
	ExpectedPrincipal string
	// DefaultUsername is an optional pre-selected username offered when
	// ExpectedPrincipal is empty. If empty, os/user.Current().Username is used
	// with leading DOMAIN\ or host/ prefixes and any @suffix stripped.
	DefaultUsername string
	// PersistTGT indicates whether the caller intends to persist the acquired
	// TGT. When false, SuppressPersistNotice is false, and Attempt <= 1, a
	// notice is printed informing the user that the sign-in will not save a
	// Kerberos ticket.
	PersistTGT bool
	// SuppressPersistNotice suppresses the non-persistence notice even when
	// PersistTGT is false. Useful for tools that never persist TGTs by design.
	SuppressPersistNotice bool
	// Notice is an optional one-line banner printed before prompting (for
	// example, "No usable existing credentials. Signing in with a password.").
	Notice string
	// Attempt is the 1-based attempt number. Values > 1 print a retry notice.
	Attempt int
	// MaxAttempts is the optional total attempts displayed in the retry notice
	// as "(Attempt/MaxAttempts)" when > 0.
	MaxAttempts int
	// OnPasswordPrompt is an optional callback invoked immediately before
	// no-echo password input starts.
	OnPasswordPrompt func()
}

// ValidUsername reports whether username is a valid bare Kerberos account
// username (non-empty valid UTF-8, no whitespace, control, or Unicode format
// characters, and none of '@', '/', or '\').
func ValidUsername(username string) bool {
	return validKerberosToken(username)
}

func validKerberosToken(s string) bool {
	return s != "" &&
		utf8.ValidString(s) &&
		!strings.ContainsAny(s, `@\/`) &&
		!strings.ContainsFunc(s, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.In(r, unicode.Cf)
		})
}

func hasUnsafeTerminalRune(s string) bool {
	return !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool {
		return unicode.IsControl(r) || unicode.In(r, unicode.Cf)
	})
}

// OpenTerminal opens the current platform's controlling terminal (/dev/tty on
// Linux and macOS, CONIN$/CONOUT$ on Windows) or returns ErrNoTerminal when
// unavailable. Callers must close the returned Terminal.
func OpenTerminal() (Terminal, error) { //nolint:ireturn // Platform-specific controlling terminal behind Terminal interface.
	return openPlatformTerminal()
}

// Password reads a principal ("user@REALM") and no-echo password bytes from
// the controlling terminal. Callers should zero the returned password slice
// with clear(password) when done.
func Password(ctx context.Context, req PasswordRequest) (string, []byte, error) {
	// Keep explicit nil check at each public entrypoint for nilaway flow analysis.
	if ctx == nil {
		return "", nil, errors.New("prompt requires a non-nil context")
	}
	if err := validateRequest(ctx, req); err != nil {
		return "", nil, err
	}
	term, err := OpenTerminal()
	if err != nil {
		return "", nil, err
	}
	principal, password, err := PasswordWithTerminal(ctx, term, req)
	if closeErr := term.Close(); closeErr != nil {
		clear(password)
		return "", nil, errors.Join(err, fmt.Errorf("close controlling terminal: %w", closeErr))
	}
	return principal, password, err
}

// PasswordWithTerminal reads a principal ("user@REALM") and no-echo password
// bytes using the provided Terminal. Callers own closing term and zeroing the
// returned password slice with clear(password) when done.
func PasswordWithTerminal(ctx context.Context, term Terminal, req PasswordRequest) (string, []byte, error) {
	// Keep explicit nil check at each public entrypoint for nilaway flow analysis.
	if ctx == nil {
		return "", nil, errors.New("prompt requires a non-nil context")
	}
	if err := validateRequest(ctx, req); err != nil {
		return "", nil, err
	}
	if term == nil {
		return "", nil, errors.New("prompt requires a non-nil terminal")
	}
	if err := writeNotices(ctx, term, req); err != nil {
		return "", nil, err
	}
	username := resolveDefaultUsername(req)
	return promptWithTerminal(ctx, term, req, username)
}

func validateRequest(ctx context.Context, req PasswordRequest) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	if banner := strings.TrimSpace(req.Notice); banner != "" && hasUnsafeTerminalRune(banner) {
		return errors.New("prompt Notice contains invalid control characters")
	}
	if expected := strings.TrimSpace(req.ExpectedPrincipal); expected != "" {
		if hasUnsafeTerminalRune(expected) {
			return errors.New("prompt ExpectedPrincipal contains invalid control characters")
		}
		return nil
	}
	realm := resolveTargetRealm(req)
	if realm == "" {
		return errors.New("prompt requires Domain, Realm, or ExpectedPrincipal")
	}
	if !validKerberosToken(realm) {
		return errors.New("prompt Domain or Realm contains invalid characters")
	}
	return nil
}

func resolveTargetRealm(req PasswordRequest) string {
	if realm := strings.TrimSpace(req.Realm); realm != "" {
		return strings.ToUpper(realm)
	}
	if domain := strings.TrimSpace(req.Domain); domain != "" {
		return strings.ToUpper(domain)
	}
	return ""
}

func displayRealm(req PasswordRequest, targetRealm string) string {
	if strings.TrimSpace(req.Realm) != "" {
		return targetRealm
	}
	if domain := strings.TrimSpace(req.Domain); domain != "" {
		return domain
	}
	return targetRealm
}

// NormalizeUsername trims whitespace and strips any leading DOMAIN\ or host/
// prefix and trailing @realm suffix from an OS or user-supplied username.
func NormalizeUsername(raw string) string {
	s := strings.TrimSpace(raw)
	if idx := strings.LastIndexAny(s, `\/`); idx >= 0 {
		s = s[idx+1:]
	}
	if idx := strings.IndexByte(s, '@'); idx >= 0 {
		s = s[:idx]
	}
	return strings.TrimSpace(s)
}

func normalizeOSUsername(raw string) string {
	return NormalizeUsername(raw)
}

func resolveDefaultUsername(req PasswordRequest) string {
	if strings.TrimSpace(req.ExpectedPrincipal) != "" {
		return ""
	}
	if req.DefaultUsername != "" {
		return req.DefaultUsername
	}
	if current, err := user.Current(); err == nil {
		return normalizeOSUsername(current.Username)
	}
	return ""
}

func parseEnteredPrincipal(raw, targetRealm string) (string, string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", "", fmt.Errorf("%w: enter a username", ErrInvalidUsername)
	}
	if !strings.Contains(trimmed, "@") {
		if !ValidUsername(trimmed) {
			return "", "", fmt.Errorf("%w: enter a valid username or principal", ErrInvalidUsername)
		}
		return trimmed, trimmed + "@" + targetRealm, nil
	}
	userPart, realmPart, ok := strings.Cut(trimmed, "@")
	if !ok || strings.Contains(realmPart, "@") || !ValidUsername(userPart) || !validKerberosToken(realmPart) {
		return "", "", fmt.Errorf("%w: enter a valid username or principal", ErrInvalidUsername)
	}
	if !strings.EqualFold(realmPart, targetRealm) {
		return "", "", fmt.Errorf("%w: principal realm %q does not match %q", ErrInvalidUsername, realmPart, targetRealm)
	}
	return userPart, userPart + "@" + targetRealm, nil
}

func writeNotices(ctx context.Context, term Terminal, req PasswordRequest) error {
	if banner := strings.TrimSpace(req.Notice); banner != "" {
		if err := writeTerminalAll(ctx, term, []byte(banner+"\n")); err != nil {
			return fmt.Errorf("write prompt notice: %w", err)
		}
	}
	if req.Attempt > 1 {
		notice := "Authentication failed; try again.\n"
		if req.MaxAttempts > 0 {
			notice = fmt.Sprintf("Authentication failed; try again (%d/%d).\n", req.Attempt, req.MaxAttempts)
		}
		if err := writeTerminalAll(ctx, term, []byte(notice)); err != nil {
			return fmt.Errorf("write retry notice: %w", err)
		}
	}
	if !req.PersistTGT && !req.SuppressPersistNotice && req.Attempt <= 1 {
		if err := writeTerminalAll(ctx, term, []byte("This sign-in will not save a Kerberos ticket.\n")); err != nil {
			return fmt.Errorf("write credential notice: %w", err)
		}
	}
	return nil
}

func promptWithTerminal(ctx context.Context, term Terminal, req PasswordRequest, username string) (string, []byte, error) {
	if expected := strings.TrimSpace(req.ExpectedPrincipal); expected != "" {
		return passwordForPrincipalWithTerminal(ctx, term, req, expected, "Kerberos password for "+expected+": ")
	}
	targetRealm := resolveTargetRealm(req)
	display := displayRealm(req, targetRealm)
	if ValidUsername(username) {
		label := "Kerberos password for " + username + "@" + display + " (" + switchUsernameHint + "): "
		password, err := readLabeledPassword(ctx, term, req, label)
		if err != nil {
			clear(password)
			return "", nil, err
		}
		if len(password) != 0 {
			return username + "@" + targetRealm, password, nil
		}
	}
	if err := writeTerminalAll(ctx, term, []byte("Username: ")); err != nil {
		return "", nil, fmt.Errorf("write terminal prompt: %w", err)
	}
	line, err := readLineFromTerminal(ctx, term)
	if err != nil {
		return "", nil, err
	}
	enteredUser, principal, err := parseEnteredPrincipal(string(line), targetRealm)
	if err != nil {
		return "", nil, err
	}
	return passwordForPrincipalWithTerminal(ctx, term, req, principal, "Kerberos password for "+enteredUser+"@"+display+": ")
}

func passwordForPrincipalWithTerminal(ctx context.Context, term Terminal, req PasswordRequest, principal, label string) (string, []byte, error) {
	password, err := readLabeledPassword(ctx, term, req, label)
	if err != nil {
		clear(password)
		return "", nil, err
	}
	if len(password) == 0 {
		return "", nil, ErrEmptyPassword
	}
	return principal, password, nil
}

func readLabeledPassword(ctx context.Context, term Terminal, req PasswordRequest, label string) ([]byte, error) {
	if ct, ok := term.(contextTerminal); ok {
		password, err := ct.readPasswordWithLabel(ctx, label, req.OnPasswordPrompt)
		if err != nil {
			clear(password)
			return nil, err
		}
		return password, nil
	}
	if err := writeTerminalAll(ctx, term, []byte(label)); err != nil {
		return nil, fmt.Errorf("write password prompt: %w", err)
	}
	if req.OnPasswordPrompt != nil {
		req.OnPasswordPrompt()
	}
	password, err := term.ReadPassword(ctx)
	if err != nil {
		clear(password)
		return nil, err //nolint:wrapcheck // Preserve caller context cancellation or terminal error.
	}
	return password, nil
}

func writeTerminalAll(ctx context.Context, term Terminal, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	if ct, ok := term.(contextTerminal); ok {
		return ct.writeContext(ctx, data)
	}
	n, err := term.Write(data)
	if err != nil {
		return fmt.Errorf("write controlling terminal: %w", err)
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func readLineFromTerminal(ctx context.Context, term Terminal) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
	}
	if ct, ok := term.(contextTerminal); ok {
		return ct.readLineContext(ctx)
	}
	return readLineGeneric(ctx, term)
}

func readLineGeneric(ctx context.Context, r io.Reader) ([]byte, error) {
	var line [terminalLineLimit]byte
	var single [1]byte
	defer clear(line[:])
	defer clear(single[:])
	length := 0
	for {
		if err := ctx.Err(); err != nil {
			return nil, err //nolint:wrapcheck // Preserve caller context cancellation.
		}
		n, err := r.Read(single[:])
		if n > 0 {
			if single[0] == '\n' {
				return copyTrimmedLine(line[:length]), nil
			}
			if length == len(line) {
				return nil, errLineLimitExceeded
			}
			line[length] = single[0]
			length++
		}
		if err != nil {
			return finishGenericReadErr(line[:length], err)
		}
	}
}

func finishGenericReadErr(partial []byte, err error) ([]byte, error) {
	if errors.Is(err, io.EOF) {
		if len(partial) > 0 {
			return copyTrimmedLine(partial), nil
		}
		return nil, io.ErrUnexpectedEOF
	}
	return nil, fmt.Errorf("read controlling terminal: %w", err)
}

func copyTrimmedLine(src []byte) []byte {
	if n := len(src); n > 0 && src[n-1] == '\r' {
		src = src[:n-1]
	}
	return append([]byte(nil), src...)
}
