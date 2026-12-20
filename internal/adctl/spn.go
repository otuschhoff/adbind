//go:build !windows

package adctl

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
				return errors.New("spn cannot be empty")
			}
			ctx := cmdContext(cmd)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("add spn: %w", err)
			}
			if err := input.credentials(cmd, &opts.AdminUser, &opts.AdminPassword); err != nil {
				return err
			}

			result, err := input.add(ctx, opts)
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
	var adOnly, keytabOnly bool

	cmd := &cobra.Command{
		Use:   "list",
		Short: "List SPNs on the AD host object and/or in the local keytab",
		Long: `Lists SPNs on the joined host computer object in Active Directory and in the
local keytab, highlighting any differences. Use --ad-only or --keytab-only to
inspect only one source.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmdContext(cmd)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("list spns: %w", err)
			}
			if adOnly && keytabOnly {
				return errors.New("--ad-only and --keytab-only cannot be used together")
			}
			opts.CheckAD = !keytabOnly
			opts.CheckKeytab = !adOnly

			result, err := input.list(ctx, opts)
			if err != nil {
				return err
			}

			if result == nil {
				return errors.New("SPN list returned no verified result")
			}
			return writeSPNReport(cmd.OutOrStdout(), "list", formatSPNListReport(result))
		},
	}

	cmd.Flags().StringVar(&opts.ConfigPath, "config", "config.yaml", "Path to adbind config file used to verify join state")
	cmd.Flags().StringVar(&opts.KeytabPath, "keytab", "", "Override keytab path (defaults to kerberos.keytab in config)")
	cmd.Flags().StringVar(&opts.LDAPServer, "server", "", "Specific LDAP server or URL to use")
	cmd.Flags().BoolVar(&adOnly, "ad-only", false, "Check only the Active Directory computer object")
	cmd.Flags().BoolVar(&keytabOnly, "keytab-only", false, "Check only the local keytab")

	return cmd
}

func formatSPNListReport(result *join.ListSPNResult) string {
	checkAD, checkKeytab := result.CheckedAD, result.CheckedKeytab
	if !checkAD && !checkKeytab {
		checkKeytab = true
	}

	var b strings.Builder
	if checkAD {
		fmt.Fprintf(&b, "Computer account: %s\nComputer DN: %s\nLDAP server: %s\n",
			result.ComputerPrincipal, result.ComputerDN, result.LDAPServer)
		writeSPNListSection(&b, "AD SPNs:\n", "No SPNs found on AD computer object.\n", result.ADSPNs)
	}
	if checkAD && checkKeytab {
		b.WriteByte('\n')
	}
	if checkKeytab {
		fmt.Fprintf(&b, "Keytab: %s\n", result.KeytabPath)
		header := ""
		if checkAD {
			header = "Keytab SPNs:\n"
		}
		writeSPNListSection(&b, header, "No SPNs found in keytab.\n", result.SPNs)
	}
	if checkAD && checkKeytab {
		writeSPNComparison(&b, result.ADSPNs, result.SPNs)
	}
	return b.String()
}

func writeSPNListSection(b *strings.Builder, header, emptyMsg string, spns []string) {
	if header != "" {
		b.WriteString(header)
	}
	if len(spns) == 0 {
		b.WriteString(emptyMsg)
		return
	}
	for _, spn := range spns {
		b.WriteString(spn)
		b.WriteByte('\n')
	}
}

func writeSPNComparison(b *strings.Builder, adSPNs, keytabSPNs []string) {
	onlyAD, onlyKeytab := diffSPNSets(adSPNs, keytabSPNs)
	b.WriteByte('\n')
	if len(onlyAD) == 0 && len(onlyKeytab) == 0 {
		b.WriteString("Status: AD and keytab SPNs match\n")
		return
	}
	b.WriteString("Status: AD and keytab SPNs differ\n")
	if len(onlyAD) > 0 {
		b.WriteString("Only in AD:\n")
		for _, spn := range onlyAD {
			b.WriteString("  ")
			b.WriteString(spn)
			b.WriteByte('\n')
		}
	}
	if len(onlyKeytab) > 0 {
		b.WriteString("Only in keytab:\n")
		for _, spn := range onlyKeytab {
			b.WriteString("  ")
			b.WriteString(spn)
			b.WriteByte('\n')
		}
	}
}

func diffSPNSets(adSPNs, keytabSPNs []string) ([]string, []string) {
	normalize := func(raw string) string {
		spn, _, _ := strings.Cut(strings.TrimSpace(raw), "@")
		return strings.ToLower(spn)
	}
	adSet := make(map[string]struct{}, len(adSPNs))
	for _, s := range adSPNs {
		if key := normalize(s); key != "" {
			adSet[key] = struct{}{}
		}
	}
	ktSet := make(map[string]struct{}, len(keytabSPNs))
	for _, s := range keytabSPNs {
		if key := normalize(s); key != "" {
			ktSet[key] = struct{}{}
		}
	}
	var onlyAD, onlyKeytab []string
	for _, s := range adSPNs {
		if _, ok := ktSet[normalize(s)]; !ok {
			onlyAD = append(onlyAD, s)
		}
	}
	for _, s := range keytabSPNs {
		if _, ok := adSet[normalize(s)]; !ok {
			onlyKeytab = append(onlyKeytab, s)
		}
	}
	return onlyAD, onlyKeytab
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
				return errors.New("spn cannot be empty")
			}
			ctx := cmdContext(cmd)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("delete spn: %w", err)
			}
			if err := input.credentials(cmd, &opts.AdminUser, &opts.AdminPassword); err != nil {
				return err
			}

			result, err := input.del(ctx, opts)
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
