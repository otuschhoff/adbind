package adcli

import (
	"context"
	"errors"
	"fmt"
	"os/user"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/kerberos/keytab"
	"github.com/otuschhoff/adbind/ad/kerberos/prompt"
	"github.com/otuschhoff/adbind/ad/observe"
)

const (
	// OpLocalUserLookup is the [observe.Event.Operation] name emitted when
	// [PromptPasswordCredentials] resolves the default OS username.
	OpLocalUserLookup = "local_user_lookup"
	// OpCredentialPrompt is the [observe.Event.Operation] name emitted when
	// [PromptPasswordCredentials] reads credentials from the terminal.
	OpCredentialPrompt = "credential_prompt" //nolint:gosec // Constant operation name for observe.Event, not a secret.
)

// PasswordPromptConfig configures interactive Kerberos password prompting via
// [PromptPasswordCredentials].
type PasswordPromptConfig struct {
	// Domain is the AD DNS domain (e.g. "example.com"). Used to derive the
	// realm when Realm is empty.
	Domain string
	// Realm is the Kerberos realm (e.g. "EXAMPLE.COM"). When empty, it is
	// derived as strings.ToUpper(strings.TrimSpace(Domain)).
	Realm string
	// Principal optionally locks the prompt to a specific principal. When
	// empty, CurrentUser is queried to suggest a default username.
	Principal string
	// Notice is an optional banner printed before prompting.
	Notice string
	// PersistTGT indicates whether the caller intends to persist the acquired
	// TGT. See [prompt.PasswordRequest.PersistTGT].
	PersistTGT bool
	// SuppressPersistNotice suppresses the non-persistence notice even when
	// PersistTGT is false.
	SuppressPersistNotice bool
	// Attempt is the 1-based attempt number (values > 1 print a retry notice).
	Attempt int
	// MaxAttempts is the optional maximum attempts shown in retry notices.
	MaxAttempts int
	// OnPasswordPrompt is invoked immediately before no-echo password input.
	OnPasswordPrompt func()
	// Hooks optionally records operation completion events ([OpLocalUserLookup]
	// and [OpCredentialPrompt]) via Hooks.Completed.
	Hooks observe.Hooks
	// OpenTerminal optionally overrides [prompt.OpenTerminal] for testing.
	OpenTerminal func() (prompt.Terminal, error)
	// CurrentUser optionally overrides [user.Current] for testing.
	CurrentUser func() (*user.User, error)
}

// PromptPasswordCredentials builds a validated [prompt.PasswordRequest], opens
// a controlling terminal, reads the Kerberos principal and password without
// echo, closes the terminal, and emits optional [observe.Hooks] operation
// completion events. Callers own zeroing the returned password slice with
// clear(password) when done.
func PromptPasswordCredentials(ctx context.Context, cfg PasswordPromptConfig) (string, []byte, error) {
	if ctx == nil {
		return "", nil, errors.New("password prompt requires a non-nil context")
	}
	req, err := buildPasswordRequest(ctx, cfg)
	if err != nil {
		return "", nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", nil, fmt.Errorf("read password: %w", ctxErr)
	}
	openTerminal := cfg.OpenTerminal
	if openTerminal == nil {
		openTerminal = prompt.OpenTerminal
	}
	terminal, err := openTerminal()
	if err != nil {
		return "", nil, fmt.Errorf("password prompt requires a controlling terminal: %w", err)
	}
	if terminal == nil {
		return "", nil, errors.New("password prompt requires a non-nil terminal")
	}
	var password []byte
	succeeded := false
	defer func() {
		if !succeeded {
			clear(password)
		}
	}()

	started := time.Now()
	principal, readPassword, promptErr := prompt.PasswordWithTerminal(ctx, terminal, req)
	password = readPassword
	if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(promptErr, ctxErr) {
		promptErr = joinPair(promptErr, ctxErr)
	}
	closeErr := terminal.Close()
	err = joinPair(promptErr, closeErr)
	cfg.Hooks.Completed(ctx, OpCredentialPrompt, started, err)
	if err != nil {
		return "", nil, fmt.Errorf("read password: %w", err)
	}
	succeeded = true
	return principal, password, nil
}

func joinPair(first, second error) error {
	if first == nil {
		return second
	}
	if second == nil {
		return first
	}
	return errors.Join(first, second)
}

func buildPasswordRequest(ctx context.Context, cfg PasswordPromptConfig) (prompt.PasswordRequest, error) {
	domain := strings.TrimSpace(cfg.Domain)
	realm := strings.ToUpper(strings.TrimSpace(cfg.Realm))
	if realm == "" {
		realm = strings.ToUpper(domain)
	}
	if realm == "" {
		return prompt.PasswordRequest{}, errors.New("password prompt requires Domain or Realm")
	}
	req := prompt.PasswordRequest{
		Domain:                domain,
		Realm:                 realm,
		Notice:                cfg.Notice,
		PersistTGT:            cfg.PersistTGT,
		SuppressPersistNotice: cfg.SuppressPersistNotice,
		Attempt:               cfg.Attempt,
		MaxAttempts:           cfg.MaxAttempts,
		OnPasswordPrompt:      cfg.OnPasswordPrompt,
	}
	if strings.TrimSpace(cfg.Principal) != "" {
		expected, err := normalizePromptPrincipal(cfg.Principal, realm)
		if err != nil {
			return prompt.PasswordRequest{}, err
		}
		req.ExpectedPrincipal = expected
		return req, nil
	}
	currentUser := cfg.CurrentUser
	if currentUser == nil {
		currentUser = user.Current
	}
	started := time.Now()
	current, err := currentUser()
	if err == nil && current == nil {
		err = errors.New("current user lookup returned nil")
	}
	cfg.Hooks.Completed(ctx, OpLocalUserLookup, started, err)
	if err != nil {
		return prompt.PasswordRequest{}, fmt.Errorf("cannot guess the current user principal; specify principal: %w", err)
	}
	req.DefaultUsername = prompt.NormalizeUsername(current.Username)
	if _, err := normalizePromptPrincipal(req.DefaultUsername, realm); err != nil {
		return prompt.PasswordRequest{}, err
	}
	return req, nil
}

func normalizePromptPrincipal(principal, realm string) (string, error) {
	normalized, err := keytab.NormalizePrincipal(principal, realm)
	if err != nil {
		return "", fmt.Errorf("invalid password principal; use user@%s: %w", realm, err)
	}
	return normalized, nil
}
