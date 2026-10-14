package main

import (
	"log"
	"os"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/spf13/cobra"
)

var version = "v0.2.0+dev"

func main() {
	// Initialize logging with debug enabled for diagnostic output
	if err := logging.Init(true); err != nil {
		log.Printf("Warning: failed to initialize logging: %v", err)
	}

	rootCmd := &cobra.Command{
		Use:           "dnsdiag",
		Short:         "DNS subsystem diagnostic tool",
		Long:          "dnsdiag is a diagnostic tool for testing the DNS subsystem without using krb5/ldap",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}

	rootCmd.AddCommand(newLiveTestCmd())

	if err := rootCmd.Execute(); err != nil {
		log.Printf("Error: %v", err)
		os.Exit(1)
	}
}
