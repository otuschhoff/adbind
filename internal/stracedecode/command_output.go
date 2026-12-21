package stracedecode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"
)

// decoderCommand owns one Cobra invocation and its output routing.
type decoderCommand struct {
	*cobra.Command
	out        io.Writer
	completion bytes.Buffer
}

// SetOut overrides the output destination, including for usage, as Cobra does.
func (c *decoderCommand) SetOut(out io.Writer) {
	c.out = out
	c.Command.SetOut(out)
}

// Execute runs the command with a background context.
func (c *decoderCommand) Execute() error {
	return c.ExecuteContext(context.Background())
}

// ExecuteContext joins generated-output failures to the original command error.
func (c *decoderCommand) ExecuteContext(ctx context.Context) error {
	if c == nil || c.Command == nil {
		return errors.New("decoder command is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	root := c.Command
	stdout, usageOut := root.OutOrStdout(), root.OutOrStderr()
	// Cobra's completion scripts capture their writer when the commands are
	// created, so the buffer must stay with this command tree.
	root.SetOut(&c.completion)
	root.InitDefaultCompletionCmd()
	defer c.completion.Reset()
	// Cobra's help callback cannot return an error, and ExecuteContextC
	// discards the write of rendered usage. Buffer both independently.
	var help, usage bytes.Buffer
	defaultHelp := root.HelpFunc()
	root.SetHelpFunc(func(cmd *cobra.Command, args []string) {
		cmd.SetOut(&help)
		defaultHelp(cmd, args)
		if cmd == root {
			cmd.SetOut(&usage)
		} else {
			cmd.SetOut(nil)
		}
	})
	defer root.SetHelpFunc(nil)
	root.PersistentPreRun = func(cmd *cobra.Command, _ []string) {
		// Hidden completion looks up stdout on the command being completed.
		if cmd.Name() == cobra.ShellCompRequestCmd {
			root.SetOut(&c.completion)
		}
	}
	defer func() { root.PersistentPreRun = nil }()
	root.SetOut(&usage)
	defer root.SetOut(c.out)

	selected, commandErr := root.ExecuteContextC(ctx)
	outputErr := errors.Join(
		flushCommandText(stdout, &help, "help"),
		flushCommandText(usageOut, &usage, "usage"),
		flushCommandText(stdout, &c.completion, "completion"),
	)
	diagnostics := root.ErrOrStderr()
	if selected != nil {
		diagnostics = selected.ErrOrStderr()
	}
	return finishCommandOutput(diagnostics, commandErr, outputErr)
}

func finishCommandOutput(diagnostics io.Writer, commandErr, outputErr error) error {
	if outputErr == nil {
		return commandErr
	}
	if _, err := writeFull(diagnostics, fmt.Appendf(nil, "Error: %v\n", outputErr)); err != nil {
		return errors.Join(commandErr, outputErr, fmt.Errorf("write decoder diagnostic: %w", err))
	}
	return errors.Join(commandErr, outputErr)
}

func (c *decoderCommand) reportWriter() io.Writer {
	if c.out != nil {
		return c.out
	}
	return os.Stdout
}

func flushCommandText(out io.Writer, text *bytes.Buffer, label string) error {
	if text.Len() == 0 {
		return nil
	}
	if _, err := writeFull(out, text.Bytes()); err != nil {
		return fmt.Errorf("write decoder %s: %w", label, err)
	}
	return nil
}
