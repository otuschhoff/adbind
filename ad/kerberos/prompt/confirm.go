package prompt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
)

// ConfirmRequest configures an interactive controlling-terminal confirmation
// prompt (e.g. requiring an explicit "yes" after displaying a plan).
type ConfirmRequest struct {
	// Plan is optional text written to the controlling terminal before flushing
	// pending input and displaying Prompt.
	Plan string
	// Prompt is the confirmation prompt label. Defaults to
	// "Apply the displayed changes? Type yes to proceed: ".
	Prompt string
	// ExpectedWord is the case-insensitive word that approves the operation.
	// Defaults to "yes".
	ExpectedWord string
	// RetryOnShort, when non-empty (default "y"), re-prompts with RetryPrompt
	// instead of canceling when the operator types this shorthand.
	RetryOnShort string
	// RetryPrompt is displayed when RetryOnShort is entered.
	RetryPrompt string
}

type flushableTerminal interface {
	requireCanonical() error
	flushInput() error
}

// Confirm opens the foreground controlling terminal, displays req.Plan, flushes
// any pre-typed input, and requires an explicit req.ExpectedWord response.
func Confirm(ctx context.Context, req ConfirmRequest) (approved bool, resultErr error) {
	term, err := openPlatformTerminal()
	if err != nil {
		return false, err
	}
	defer func() { resultErr = errors.Join(resultErr, term.Close()) }()
	return ConfirmWithTerminal(ctx, term, req)
}

// ConfirmWithTerminal runs [Confirm] against an injected [Terminal] for testing.
func ConfirmWithTerminal(ctx context.Context, term Terminal, req ConfirmRequest) (bool, error) {
	if ctx == nil {
		return false, errors.New("confirmation requires a non-nil context")
	}
	if term == nil {
		return false, ErrNoTerminal
	}
	if ft, ok := term.(flushableTerminal); ok {
		if err := ft.requireCanonical(); err != nil {
			return false, err
		}
	}
	expected := strings.TrimSpace(req.ExpectedWord)
	if expected == "" {
		expected = "yes"
	}
	label := req.Prompt
	if label == "" {
		label = fmt.Sprintf("Apply the displayed changes? Type %s to proceed: ", expected)
	}
	retryShort := req.RetryOnShort
	if retryShort == "" && strings.EqualFold(expected, "yes") {
		retryShort = "y"
	}
	retryLabel := req.RetryPrompt
	if retryLabel == "" {
		retryLabel = fmt.Sprintf("Please type the full word '%s' to confirm (anything else cancels): ", expected)
	}

	if req.Plan != "" {
		if err := writePromptBytes(ctx, term, []byte(req.Plan)); err != nil {
			return false, fmt.Errorf("show confirmation plan: %w", err)
		}
	}
	if ft, ok := term.(flushableTerminal); ok {
		// Input typed before the plan was shown is not approval.
		if err := ft.flushInput(); err != nil {
			return false, fmt.Errorf("flush pending confirmation input: %w", err)
		}
	}

	currentPrompt := label
	for {
		if err := ctx.Err(); err != nil {
			return false, err //nolint:wrapcheck // Preserve caller context cancellation.
		}
		if err := writePromptBytes(ctx, term, []byte(currentPrompt)); err != nil {
			return false, fmt.Errorf("write confirmation prompt: %w", err)
		}
		line, err := readPromptLine(ctx, term)
		if err != nil {
			return false, err
		}
		answer := strings.TrimSpace(string(line))
		clear(line)
		if strings.EqualFold(answer, expected) {
			return true, ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
		}
		if retryShort != "" && strings.EqualFold(answer, retryShort) {
			currentPrompt = retryLabel
			continue
		}
		return false, ctx.Err() //nolint:wrapcheck // Preserve caller context cancellation.
	}
}

func writePromptBytes(ctx context.Context, term Terminal, data []byte) error {
	if ct, ok := term.(contextTerminal); ok {
		return ct.writeContext(ctx, data)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	n, err := term.Write(data)
	if err != nil {
		return err
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func readPromptLine(ctx context.Context, term Terminal) ([]byte, error) {
	if ct, ok := term.(contextTerminal); ok {
		return ct.readLineContext(ctx)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var line [terminalLineLimit]byte
	defer clear(line[:])
	total := 0
	for total < len(line) {
		n, err := term.Read(line[total : total+1])
		if n > 0 {
			if line[total] == '\n' {
				end := total
				if end > 0 && line[end-1] == '\r' {
					end--
				}
				return append([]byte(nil), line[:end]...), nil
			}
			total += n
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
	}
	return nil, errLineLimitExceeded
}
