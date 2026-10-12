package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/otuschhoff/adbind/pkg/servicelog"
	"github.com/otuschhoff/adbind/pkg/windowsinstall"
	"github.com/otuschhoff/adbind/pkg/windowsjoin"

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
	return newWindowsJoinCommand(windowsjoin.ValidateWindowsOptions)
}

func newWindowsJoinCommand(validate func(windowsjoin.Options) (windowsjoin.Plan, error)) *cobra.Command {
	cmd := newWindowsJoinOperatorCommand(validate, windowsjoin.RequireQualifiedWindows, windowsjoin.RunWindows,
		func(out io.Writer) ([]byte, error) { return windowsjoin.ReadAuthorityPassword(os.Stdin, out) })
	cmd.AddCommand(newWindowsJoinStatusCommand(windowsjoin.InspectWindows))
	return cmd
}

func newWindowsJoinOperatorCommand(
	validate func(windowsjoin.Options) (windowsjoin.Plan, error),
	qualified func() error,
	run func(context.Context, windowsjoin.Options, []byte) (windowsjoin.Result, error),
	password func(io.Writer) ([]byte, error),
) *cobra.Command {
	var opts windowsjoin.Options
	cmd := &cobra.Command{Use: "join", Short: "Plan separate Windows adbind account credentials (live W20 qualification pending)",
		SilenceUsage: true,
		Long: "Windows join provisions a separate dedicated account, never the Windows host account. " +
			"Dry-run performs no AD lookups, reads no passwords and makes no changes. " +
			"Live mutation remains unavailable until W20 native lifecycle qualification.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			if !opts.DryRun {
				if err := qualified(); err != nil {
					return err
				}
			}
			plan, err := validate(opts)
			if err != nil {
				return err
			}
			if opts.DryRun {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(plan)
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			secret, err := password(cmd.ErrOrStderr())
			defer clear(secret)
			if err != nil {
				return err
			}
			if err := cmd.Context().Err(); err != nil {
				return err
			}
			result, runErr := run(cmd.Context(), opts, secret)
			if runErr == nil && result.Status != "published" {
				runErr = errors.New("dedicated-account operation did not confirm publication")
			}
			if result.SchemaVersion != 0 {
				return errors.Join(runErr, json.NewEncoder(cmd.OutOrStdout()).Encode(result))
			}
			if runErr == nil {
				return errors.New("dedicated-account operation returned no verified result")
			}
			return runErr
		}}
	flags := cmd.Flags()
	flags.StringVar(&opts.Domain, "domain", "", "Explicit AD DNS domain")
	flags.StringVar(&opts.Account, "account", "", "Separate computer-style account ending in $ (never the host account)")
	flags.StringVar(&opts.OU, "ou", "", "Explicit full target OU/container DN")
	flags.StringVar(&opts.Server, "server", "", "Exact owning DC DNS name in the selected domain")
	flags.StringVar(&opts.User, "user", "", "Explicit delegated provisioning authority user; never include a password")
	flags.StringVar(&opts.Keytab, "keytab", "", "Absolute local keytab publication path")
	flags.StringVar(&opts.OwnershipRecord, "ownership-record", "", "Absolute protected ownership metadata path beside the keytab")
	flags.StringVar(&opts.CAFile, "tls-ca", "", "Optional local upstream CA PEM file")
	flags.StringVar(&opts.AccountGUID, "account-guid", "", "Exact existing dedicated account GUID for adoption/rotation")
	flags.StringVar(&opts.AccountSID, "account-sid", "", "Exact existing dedicated account SID for adoption/rotation")
	flags.StringVar(&opts.Resume, "resume", "", "Recorded operation ID to reconcile without password reset")
	flags.BoolVar(&opts.AdoptExisting, "adopt-existing", false, "Explicit adoption of a durably proven-owned dedicated account")
	flags.BoolVar(&opts.Rotate, "rotate", false, "Explicit coordinated dedicated account password/keytab rotation")
	flags.BoolVar(&opts.AcknowledgeAccountChange, "acknowledge-account-change", false, "Acknowledge the irreversible remote password-change boundary")
	flags.BoolVar(&opts.DryRun, "dry-run", false, "Validate local options only; no secret input, AD lookups or mutation")
	flags.DurationVar(&opts.Timeout, "timeout", time.Minute, "Total operation deadline (one second to five minutes)")
	flags.Bool("json", false, "Emit schema-versioned JSON (dry-run always emits JSON)")
	return cmd
}

func newWindowsJoinStatusCommand(inspect func(context.Context, windowsjoin.StatusOptions) (windowsjoin.LocalStatus, error)) *cobra.Command {
	opts := windowsjoin.StatusOptions{Timeout: 10 * time.Second}
	cmd := &cobra.Command{Use: "status", Short: "Inspect protected local dedicated-account evidence without contacting AD",
		Args: cobra.NoArgs, SilenceUsage: true,
		Long: "Read-only local ownership or exact-operation inspection. Requires local elevation, creates no files, " +
			"prompts for no password and performs no AD lookups. Local evidence does not prove current AD health or replication.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			view, err := inspect(cmd.Context(), opts)
			if view.SchemaVersion == 0 {
				if err == nil {
					return errors.New("local inspection returned no verified result")
				}
				return err
			}
			if err == nil && view.Status == "recovery_required" {
				err = windowsjoin.ErrRecoveryRequired
			}
			return errors.Join(err, json.NewEncoder(cmd.OutOrStdout()).Encode(view))
		}}
	cmd.Flags().StringVar(&opts.OwnershipRecord, "ownership-record", "", "Absolute protected ownership metadata path")
	cmd.Flags().StringVar(&opts.OperationID, "operation-id", "", "Exact operation journal to inspect; omit for published ownership only")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", 10*time.Second, "Local inspection deadline (one second to 30 seconds)")
	cmd.Flags().Bool("json", false, "Output schema-versioned JSON (status always emits JSON)")
	return cmd
}

func newSPNCmd() *cobra.Command {
	cmd := unsupportedCommand("spn", "Windows host SPN management is not implemented")
	for _, name := range []string{"add", "list", "del"} {
		cmd.AddCommand(unsupportedCommand(name, "Windows host SPN management is not implemented"))
	}
	return cmd
}

func newServiceCmd() *cobra.Command {
	cmd := &cobra.Command{Use: "service", Short: "Manage the Windows proxy service"}
	cmd.AddCommand(newEnableCmd())
	cmd.AddCommand(newManageCommand("disable", windowsinstall.Disable), newManageCommand("show", windowsinstall.Inspect),
		newManageCommand("restart", windowsinstall.Restart), newManageCommand("status", windowsinstall.Inspect),
		newLogCommand(windowsinstall.Inspect, servicelog.Query))
	return cmd
}

func newEnableCmd() *cobra.Command {
	return newEnableCommand(windowsinstall.Enable)
}

func newEnableCommand(enable func(context.Context, windowsinstall.Options) (windowsinstall.Result, error)) *cobra.Command {
	opts := windowsinstall.Options{Name: "adbind", Timeout: 30 * time.Second}
	cmd := &cobra.Command{Use: "enable", Short: "Transactionally provision and verify the Windows service", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := enable(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		}}
	flags := cmd.Flags()
	flags.Bool("json", false, "Output schema-versioned JSON (enable always emits JSON)")
	flags.StringVar(&opts.Name, "name", "adbind", "Owned service instance name (distinct names use isolated known-folder roots)")
	flags.StringVar(&opts.Config, "config", "", "Absolute source Windows proxy configuration")
	flags.StringVar(&opts.Binary, "binary", "", "Absolute source adbind Windows executable")
	flags.StringVar(&opts.Keytab, "keytab", "", "Explicit source keytab replacement; omit only for an already provisioned keytab")
	flags.StringVar(&opts.Principal, "principal", "", "Explicit fully qualified principal present in the keytab")
	flags.BoolVar(&opts.AcknowledgeAuthRaceRisk, "acknowledge-auth-race-risk", false, "Acknowledge parallel password-check lockout/load risks")
	flags.BoolVar(&opts.AcknowledgePasswordCacheRisk, "acknowledge-password-cache-risk", false, "Acknowledge opt-in credential cache risks")
	flags.BoolVar(&opts.Firewall, "firewall", false, "Opt in to narrowly scoped inbound firewall provisioning")
	flags.BoolVar(&opts.DryRun, "dry-run", false, "Inspect inputs and ownership without modifying the host or contacting AD")
	flags.BoolVar(&opts.RequireReady, "require-ready", false, "Require fully ready listeners, DC roles and logging within the deadline")
	flags.DurationVar(&opts.Timeout, "timeout", 30*time.Second, "Provisioning deadline (at most 30 seconds)")
	return cmd
}
