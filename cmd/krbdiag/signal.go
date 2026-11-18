package main

import (
	"context"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/internal/diagsignal"
)

func runSignalDiagnostic(cmd *cobra.Command) int {
	return diagsignal.Run(func(ctx context.Context) int { return diagnosticExitCode(ctx, cmd) })
}
