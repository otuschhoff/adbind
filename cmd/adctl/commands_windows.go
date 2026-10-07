package main

import (
	"fmt"

	"github.com/spf13/cobra"
)

func unsupportedCommand(name, reason string) *cobra.Command {
	return &cobra.Command{
		Use: name, Short: reason, DisableFlagParsing: true,
		RunE: func(*cobra.Command, []string) error {
			return fmt.Errorf("%s is unsupported on Windows: %s", name, reason)
		},
	}
}

func newJoinCmd() *cobra.Command {
	return unsupportedCommand("join", "Windows AD installation/provisioning is not implemented (W14)")
}

func newSPNCmd() *cobra.Command {
	cmd := unsupportedCommand("spn", "Windows host SPN management is not implemented")
	for _, name := range []string{"add", "list", "del"} {
		cmd.AddCommand(unsupportedCommand(name, "Windows host SPN management is not implemented"))
	}
	return cmd
}

func newServiceCmd() *cobra.Command {
	cmd := unsupportedCommand("service", "Windows service management is not implemented (W13-W15)")
	for _, name := range []string{"enable", "disable", "show", "restart", "status", "log"} {
		cmd.AddCommand(unsupportedCommand(name, "Windows service management is not implemented (W13-W15)"))
	}
	return cmd
}
