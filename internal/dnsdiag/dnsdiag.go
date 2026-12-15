// Package dnsdiag provides the adctl dnsdiag subcommand for diagnosing DNS
// routing and service discovery.
package dnsdiag

import (
	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// NewCommand constructs the `adctl dnsdiag` subcommand.
func NewCommand(logger *logging.Logger) *cobra.Command {
	return newDiagnosticCommand(logger, func() []string { return dns.LoadOSDNSServers(logger) })
}

func newDiagnosticCommand(logger *logging.Logger, loadOS func() []string) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "dnsdiag",
		Short:         "DNS subsystem diagnostic tool",
		Long:          "dnsdiag is a diagnostic tool for testing the DNS subsystem without using krb5/ldap",
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	rootCmd.AddCommand(newLiveTestCmd(logger, loadOS))
	return rootCmd
}
