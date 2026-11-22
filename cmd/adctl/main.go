// Package main provides the adctl administration command.
package main

import (
	"log"
	"os"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/logging"
)

var version = "v0.8.5+dev"

func main() {
	os.Exit(controlMain())
}

func controlMain() int {
	if err := logging.Init(true); err != nil {
		log.Printf("Warning: failed to initialize logging: %v", err)
	}

	ctx, cancel := controlContext()
	defer cancel()
	if err := newControlCommand().ExecuteContext(ctx); err != nil {
		log.Printf("Error: %v", err)
		return commandExitCode(err)
	}
	return 0
}

func newControlCommand() *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "adctl",
		Short:         "Active Directory control tool for adbind",
		Long:          "adctl performs host lifecycle and Active Directory management actions for adbind-managed systems.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}

	rootCmd.AddCommand(newJoinCmd())
	rootCmd.AddCommand(newSPNCmd())
	addPlatformCommands(rootCmd)

	return rootCmd
}
