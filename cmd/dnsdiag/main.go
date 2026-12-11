// Command dnsdiag diagnoses DNS routing and service discovery.
package main

import (
	"context"
	"os"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/internal/diagoutput"
	"github.com/otuschhoff/adbind/internal/diagsignal"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
)

var version = "v0.20.3+dev"

func main() {
	os.Exit(dnsMain())
}

func dnsMain() int {
	logger := logging.NewStartupLogger(false)
	defer logger.DrainStartup()
	return runSignalDiagnostic(newDiagnosticCommand(logger, func() []string { return dns.LoadOSDNSServers(logger) }))
}

func newDiagnosticCommand(logger *logging.Logger, loadOS func() []string) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "dnsdiag",
		Short:         "DNS subsystem diagnostic tool",
		Long:          "dnsdiag is a diagnostic tool for testing the DNS subsystem without using krb5/ldap",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}

	rootCmd.AddCommand(newLiveTestCmd(logger, loadOS))
	return rootCmd
}

func runSignalDiagnostic(cmd *cobra.Command) int {
	return diagsignal.Run(func(ctx context.Context) int { return diagnosticExitCode(ctx, cmd) })
}

func diagnosticExitCode(ctx context.Context, cmd *cobra.Command) int {
	if err := cmd.ExecuteContext(ctx); err != nil {
		diagoutput.PrintError(ctx, cmd.ErrOrStderr(), err)
		return 1
	}
	return 0
}
