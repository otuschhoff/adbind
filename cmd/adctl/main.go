// Package main provides the adctl administration command.
package main

import (
	"context"
	"log"
	"os"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/internal/diagsignal"
	"github.com/otuschhoff/adbind/internal/dnsdiag"
	"github.com/otuschhoff/adbind/internal/krbdiag"
	"github.com/otuschhoff/adbind/pkg/logging"
)

var version = "v0.23.22+dev"

func main() {
	os.Exit(controlMain())
}

func controlMain() int {
	logger := logging.NewStartupLogger(true)
	defer logger.DrainStartup()

	return diagsignal.Run(func(ctx context.Context) int {
		if err := newControlCommand(logger).ExecuteContext(ctx); err != nil {
			log.Printf("Error: %v", err)
			return commandExitCode(err)
		}
		return 0
	})
}

func newControlCommand(appLogger *logging.Logger) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "adctl",
		Short:         "Active Directory control tool for adbind",
		Long:          "adctl performs host lifecycle and Active Directory management actions for adbind-managed systems.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}

	rootCmd.AddCommand(newJoinCmd(appLogger))
	rootCmd.AddCommand(newSPNCmd(appLogger))
	rootCmd.AddCommand(newPKICmd(appLogger))
	rootCmd.AddCommand(krbdiag.NewCommand(appLogger))
	rootCmd.AddCommand(dnsdiag.NewCommand(appLogger))
	addPlatformCommands(appLogger, rootCmd)

	return rootCmd
}
