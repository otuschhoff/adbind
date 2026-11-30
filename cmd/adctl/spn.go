//go:build !windows

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/join"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type spnCommandDependencies struct {
	add         func(context.Context, join.AddSPNOptions) (*join.AddSPNResult, error)
	list        func(context.Context, join.ListSPNOptions) (*join.ListSPNResult, error)
	del         func(context.Context, join.DeleteSPNOptions) (*join.DeleteSPNResult, error)
	credentials func(*cobra.Command, *string, *string) error
}

func newSPNCmd(logger *logging.Logger) *cobra.Command {
	return newSPNCommand(spnCommandDependencies{
		add: func(ctx context.Context, opts join.AddSPNOptions) (*join.AddSPNResult, error) {
			return join.AddSPN(ctx, logger, opts)
		},
		list: func(ctx context.Context, opts join.ListSPNOptions) (*join.ListSPNResult, error) {
			return join.ListSPNs(ctx, logger, opts)
		},
		del: func(ctx context.Context, opts join.DeleteSPNOptions) (*join.DeleteSPNResult, error) {
			return join.DeleteSPN(ctx, logger, opts)
		},
		credentials: ensureAdminCredsContext,
	})
}

func newSPNCommand(input spnCommandDependencies) *cobra.Command {
	spnCmd := &cobra.Command{
		Use:   "spn",
		Short: "Manage service principal names for the joined host",
	}
	spnCmd.AddCommand(newSPNAddCmd(input))
	spnCmd.AddCommand(newSPNListCmd(input))
	spnCmd.AddCommand(newSPNDelCmd(input))
	return spnCmd
}

func newSPNAddCmd(input spnCommandDependencies) *cobra.Command {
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
			if err := cmd.Context().Err(); err != nil {
				return fmt.Errorf("add spn: %w", err)
			}
			if err := input.credentials(cmd, &opts.AdminUser, &opts.AdminPassword); err != nil {
				return err
			}

			result, err := input.add(cmd.Context(), opts)
			if err != nil {
				return err
			}

			if result == nil {
				return errors.New("SPN add returned no verified result")
			}
			status := "SPN entries already present"
			if result.AddedToKeytab {
				status = "added new SPN entries"
			}
			return writeSPNReport(cmd.OutOrStdout(), "add", fmt.Sprintf(
				"SPN added: %s\nComputer account: %s\nComputer DN: %s\nLDAP server: %s\nKeytab: %s\nKeytab update: %s\n",
				result.SPN, result.ComputerPrincipal, result.ComputerDN, result.LDAPServer, result.KeytabPath, status))
		},
	}

	cmd.Flags().StringVar(&opts.AdminUser, "user", "", "AD admin user; prompts if omitted")
	cmd.Flags().StringVar(&opts.ConfigPath, "config", "config.yaml", "Path to adbind config file used to verify join state")
	cmd.Flags().StringVar(&opts.LDAPServer, "server", "", "Specific LDAP server or URL to use")
	cmd.Flags().StringVar(&opts.KeytabPath, "keytab", "", "Override keytab path (defaults to kerberos.keytab in config)")

	return cmd
}

func newSPNListCmd(input spnCommandDependencies) *cobra.Command {
	var opts join.ListSPNOptions

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List SPNs present in the local keytab",
		Long:  "Lists all SPN-style principals currently present in the joined host keytab.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := cmd.Context().Err(); err != nil {
				return fmt.Errorf("list spns: %w", err)
			}
			result, err := input.list(cmd.Context(), opts)
			if err != nil {
				return err
			}

			if result == nil {
				return errors.New("SPN list returned no verified result")
			}
			if err := writeSPNReport(cmd.OutOrStdout(), "list", fmt.Sprintf("Keytab: %s\n", result.KeytabPath)); err != nil {
				return err
			}
			if len(result.SPNs) == 0 {
				return writeSPNReport(cmd.OutOrStdout(), "list", "No SPNs found in keytab.\n")
			}
			for _, spn := range result.SPNs {
				if err := writeSPNReport(cmd.OutOrStdout(), "list", spn+"\n"); err != nil {
					return err
				}
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&opts.ConfigPath, "config", "config.yaml", "Path to adbind config file used to verify join state")
	cmd.Flags().StringVar(&opts.KeytabPath, "keytab", "", "Override keytab path (defaults to kerberos.keytab in config)")

	return cmd
}

func newSPNDelCmd(input spnCommandDependencies) *cobra.Command {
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
			if err := cmd.Context().Err(); err != nil {
				return fmt.Errorf("delete spn: %w", err)
			}
			if err := input.credentials(cmd, &opts.AdminUser, &opts.AdminPassword); err != nil {
				return err
			}

			result, err := input.del(cmd.Context(), opts)
			if err != nil {
				return err
			}

			if result == nil {
				return errors.New("SPN del returned no verified result")
			}
			adStatus := "SPN not present"
			if result.RemovedFromAD {
				adStatus = "SPN removed"
			}
			keytabStatus := "matching principal entries not present"
			if result.RemovedFromKeytab {
				keytabStatus = "removed matching principal entries"
			}
			return writeSPNReport(cmd.OutOrStdout(), "del", fmt.Sprintf(
				"SPN deleted: %s\nComputer account: %s\nComputer DN: %s\nLDAP server: %s\nKeytab: %s\nAD update: %s\nKeytab update: %s\n",
				result.SPN, result.ComputerPrincipal, result.ComputerDN, result.LDAPServer, result.KeytabPath, adStatus, keytabStatus))
		},
	}

	cmd.Flags().StringVar(&opts.AdminUser, "user", "", "AD admin user; prompts if omitted")
	cmd.Flags().StringVar(&opts.ConfigPath, "config", "config.yaml", "Path to adbind config file used to verify join state")
	cmd.Flags().StringVar(&opts.LDAPServer, "server", "", "Specific LDAP server or URL to use")
	cmd.Flags().StringVar(&opts.KeytabPath, "keytab", "", "Override keytab path (defaults to kerberos.keytab in config)")

	return cmd
}

func writeSPNReport(out io.Writer, operation, report string) error {
	_, err := strings.NewReader(report).WriteTo(out)
	if err != nil {
		return fmt.Errorf("SPN %s completed, but result output failed: %w", operation, err)
	}
	return nil
}

func ensureAdminCredsContext(cmd *cobra.Command, user *string, password *string) error {
	if err := cmd.Context().Err(); err != nil {
		return fmt.Errorf("prepare admin credentials: %w", err)
	}
	input := joinCommandDependencies{terminal: isJoinTerminal, line: readJoinInputLine, password: readJoinPassword}
	if strings.TrimSpace(*user) == "" {
		value, err := promptJoinValue(cmd, input, "Admin user: ")
		if err != nil {
			return err
		}
		*user = value
	}
	if *password != "" {
		return nil
	}
	if !input.terminal(cmd.InOrStdin()) {
		return errors.New("SPN admin password input requires an interactive terminal")
	}
	if _, err := fmt.Fprint(cmd.OutOrStdout(), "Admin password: "); err != nil {
		return fmt.Errorf("write SPN password prompt: %w", err)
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
	return nil
}
