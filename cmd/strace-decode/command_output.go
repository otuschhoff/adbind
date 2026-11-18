package main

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
	out io.Writer
}

// SetOut overrides both help and usage destinations, as Cobra does.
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
	root := c.Command
	stdout, usageOut := root.OutOrStdout(), root.OutOrStderr()
	// Cobra's completion scripts capture stdout when the commands are created.
	root.InitDefaultCompletionCmd()
	// Cobra's help callback cannot return an error, and ExecuteContextC
	// discards the write of rendered usage. Buffer just those texts.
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
			root.SetOut(stdout)
		}
	}
	defer func() { root.PersistentPreRun = nil }()
	root.SetOut(&usage)
	defer root.SetOut(c.out)

	selected, commandErr := root.ExecuteContextC(ctx)
	outputErr := errors.Join(
		flushCommandText(stdout, &help, "help"),
		flushCommandText(usageOut, &usage, "usage"),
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
