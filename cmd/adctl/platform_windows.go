package main

import "github.com/spf13/cobra"

func addPlatformCommands(cmd *cobra.Command) {
	cmd.AddCommand(newServiceCmd())
}
