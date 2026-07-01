package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/join"
	"github.com/spf13/cobra"
)

func newSPNCmd() *cobra.Command {
	spnCmd := &cobra.Command{
		Use:   "spn",
		Short: "Manage service principal names for the joined host",
	}
	spnCmd.AddCommand(newSPNAddCmd())
	return spnCmd
}

func newSPNAddCmd() *cobra.Command {
	var opts join.AddSPNOptions

	cmd := &cobra.Command{
		Use:   "add <SPN>",
		Short: "Add an SPN in AD and to the local keytab",
		Long: `Adds the given SPN to the joined host computer account in Active Directory
and clones the machine key material into the local keytab for that SPN.
This command requires the host to be already joined.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.SPN = strings.TrimSpace(args[0])
			if opts.SPN == "" {
				return fmt.Errorf("spn cannot be empty")
			}

			if strings.TrimSpace(opts.AdminUser) == "" {
				user, err := promptLine("Admin user: ")
				if err != nil {
					return err
				}
				opts.AdminUser = user
			}
			if strings.TrimSpace(opts.AdminPassword) == "" {
				password, err := promptPassword("Admin password: ")
				if err != nil {
					return err
				}
				opts.AdminPassword = password
			}

			result, err := join.AddSPN(context.Background(), opts)
			if err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "SPN added: %s\n", result.SPN)
			fmt.Fprintf(cmd.OutOrStdout(), "Computer account: %s\n", result.ComputerPrincipal)
			fmt.Fprintf(cmd.OutOrStdout(), "Computer DN: %s\n", result.ComputerDN)
			fmt.Fprintf(cmd.OutOrStdout(), "LDAP server: %s\n", result.LDAPServer)
			fmt.Fprintf(cmd.OutOrStdout(), "Keytab: %s\n", result.KeytabPath)
			if result.AddedToKeytab {
				fmt.Fprintln(cmd.OutOrStdout(), "Keytab update: added new SPN entries")
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "Keytab update: SPN entries already present")
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.AdminUser, "user", "", "AD admin user; prompts if omitted")
	cmd.Flags().StringVar(&opts.ConfigPath, "config", "config.yaml", "Path to adbind config file used to verify join state")
	cmd.Flags().StringVar(&opts.LDAPServer, "server", "", "Specific LDAP server or URL to use")
	cmd.Flags().StringVar(&opts.KeytabPath, "keytab", "", "Override keytab path (defaults to kerberos.keytab in config)")

	return cmd
}