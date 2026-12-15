// Package main provides the adctl administration command.
package main

import (
	"log"
	"os"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/logging"
)

var version = "v0.21.3+dev"

func main() {
	os.Exit(controlMain())
}

func controlMain() int {
	logger := logging.NewStartupLogger(true)
	defer logger.DrainStartup()

	ctx, cancel := controlContext()
	defer cancel()
	if err := newControlCommand(logger).ExecuteContext(ctx); err != nil {
		log.Printf("Error: %v", err)
		return commandExitCode(err)
	}
	return 0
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
	addPlatformCommands(appLogger, rootCmd)

	return rootCmd
}
