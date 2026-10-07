package main

import (
	"log"
	"os"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/spf13/cobra"
)

var version = "v0.1.0+dev"

func main() {
	if err := logging.Init(true); err != nil {
		log.Printf("Warning: failed to initialize logging: %v", err)
	}

	if err := newControlCommand().Execute(); err != nil {
		log.Printf("Error: %v", err)
		os.Exit(1)
	}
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
