//go:build !windows

package main

import (
	"errors"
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
	spnCmd.AddCommand(newSPNListCmd())
	spnCmd.AddCommand(newSPNDelCmd())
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

			if err := ensureAdminCredsContext(cmd, &opts.AdminUser, &opts.AdminPassword); err != nil {
				return err
			}

			result, err := join.AddSPN(cmd.Context(), opts)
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

func newSPNListCmd() *cobra.Command {
	var opts join.ListSPNOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List SPNs present in the local keytab",
		Long:  "Lists all SPN-style principals currently present in the joined host keytab.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			result, err := join.ListSPNs(cmd.Context(), opts)
			if err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "Keytab: %s\n", result.KeytabPath)
			if len(result.SPNs) == 0 {
				fmt.Fprintln(cmd.OutOrStdout(), "No SPNs found in keytab.")
				return nil
			}
			for _, spn := range result.SPNs {
				fmt.Fprintln(cmd.OutOrStdout(), spn)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.ConfigPath, "config", "config.yaml", "Path to adbind config file used to verify join state")
	cmd.Flags().StringVar(&opts.KeytabPath, "keytab", "", "Override keytab path (defaults to kerberos.keytab in config)")

	return cmd
}

func newSPNDelCmd() *cobra.Command {
	var opts join.DeleteSPNOptions

	cmd := &cobra.Command{
		Use:   "del <SPN>",
		Short: "Delete an SPN in AD and from the local keytab",
		Long: `Deletes the given SPN from the joined host computer account in Active Directory
and removes matching principal entries from the local keytab.
This command requires the host to be already joined.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			opts.SPN = strings.TrimSpace(args[0])
			if opts.SPN == "" {
				return fmt.Errorf("spn cannot be empty")
			}

			if err := ensureAdminCredsContext(cmd, &opts.AdminUser, &opts.AdminPassword); err != nil {
				return err
			}

			result, err := join.DeleteSPN(cmd.Context(), opts)
			if err != nil {
				return err
			}

			fmt.Fprintf(cmd.OutOrStdout(), "SPN deleted: %s\n", result.SPN)
			fmt.Fprintf(cmd.OutOrStdout(), "Computer account: %s\n", result.ComputerPrincipal)
			fmt.Fprintf(cmd.OutOrStdout(), "Computer DN: %s\n", result.ComputerDN)
			fmt.Fprintf(cmd.OutOrStdout(), "LDAP server: %s\n", result.LDAPServer)
			fmt.Fprintf(cmd.OutOrStdout(), "Keytab: %s\n", result.KeytabPath)
			if result.RemovedFromAD {
				fmt.Fprintln(cmd.OutOrStdout(), "AD update: SPN removed")
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "AD update: SPN not present")
			}
			if result.RemovedFromKeytab {
				fmt.Fprintln(cmd.OutOrStdout(), "Keytab update: removed matching principal entries")
			} else {
				fmt.Fprintln(cmd.OutOrStdout(), "Keytab update: matching principal entries not present")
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

func ensureAdminCredsContext(cmd *cobra.Command, user *string, password *string) error {
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	input := joinCommandDependencies{terminal: isJoinTerminal, line: readJoinInputLine, password: readJoinPassword}
	if strings.TrimSpace(*user) == "" {
		value, err := promptJoinValue(cmd, input, "Admin user: ")
		if err != nil {
			return err
		}
		*user = value
	}
	if *password == "" {
		if !input.terminal(cmd.InOrStdin()) {
			return errors.New("SPN admin password input requires an interactive terminal")
		}
		if _, err := fmt.Fprint(cmd.OutOrStdout(), "Admin password: "); err != nil {
			return err
		}
		value, err := input.password(cmd.Context(), cmd.InOrStdin())
		if _, newlineErr := fmt.Fprintln(cmd.OutOrStdout()); newlineErr != nil {
			return errors.Join(err, newlineErr)
		}
		if err != nil {
			return err
		}
		if value == "" {
			return errors.New("admin password cannot be empty")
		}
		*password = value
	}
	return nil
}
