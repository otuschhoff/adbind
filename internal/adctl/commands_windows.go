package adctl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/servicelog"
	"github.com/otuschhoff/adbind/pkg/windowsinstall"
	"github.com/otuschhoff/adbind/pkg/windowsjoin"
)

const defaultJoinStatusTimeout = 10 * time.Second

func unsupportedCommand(name, reason string) *cobra.Command {
	return &cobra.Command{
		Use: name, Short: reason, DisableFlagParsing: true,
		RunE: func(*cobra.Command, []string) error {
			return fmt.Errorf("%s is unsupported on Windows: %s", name, reason)
		},
	}
}

func newJoinCmd(logger *logging.Logger) *cobra.Command {
	return newWindowsJoinCommand(logger, windowsjoin.ValidateWindowsOptions)
}

func newWindowsJoinCommand(logger *logging.Logger, validate func(windowsjoin.Options) (windowsjoin.Plan, error)) *cobra.Command {
	cmd := newWindowsJoinResolvedCommand(validate, windowsjoin.RequireQualifiedWindows,
		func(ctx context.Context, opts windowsjoin.Options, password []byte) (windowsjoin.Result, error) {
			return windowsjoin.RunWindows(ctx, logger, opts, password)
		},
		func(out io.Writer) ([]byte, error) { return windowsjoin.ReadAuthorityPassword(os.Stdin, out) },
		func(ctx context.Context, o windowsjoin.Options, out io.Writer) (windowsjoin.Options, error) {
			return windowsjoin.ResolveWindowsOptions(ctx, o, func(label string) (string, error) {
				return windowsjoin.ReadJoinValue(os.Stdin, out, label)
			})
		})
	cmd.AddCommand(newWindowsJoinStatusCommand(windowsjoin.InspectWindows))
	return cmd
}

func newWindowsJoinOperatorCommand(
	validate func(windowsjoin.Options) (windowsjoin.Plan, error),
	qualified func() error,
	run func(context.Context, windowsjoin.Options, []byte) (windowsjoin.Result, error),
	password func(io.Writer) ([]byte, error),
) *cobra.Command {
	return newWindowsJoinResolvedCommand(validate, qualified, run, password,
		func(_ context.Context, o windowsjoin.Options, _ io.Writer) (windowsjoin.Options, error) {
			return o, nil
		})
}

func newWindowsJoinResolvedCommand(
	validate func(windowsjoin.Options) (windowsjoin.Plan, error),
	qualified func() error,
	run func(context.Context, windowsjoin.Options, []byte) (windowsjoin.Result, error),
	password func(io.Writer) ([]byte, error),
	resolve func(context.Context, windowsjoin.Options, io.Writer) (windowsjoin.Options, error),
) *cobra.Command {
	var opts windowsjoin.Options
	cmd := &cobra.Command{
		Use: "join", Short: "Plan separate Windows adbind account credentials (live W20 qualification pending)",
		SilenceUsage: true,
		Long: "Windows join provisions a separate dedicated account, never the Windows host account. " +
			"Missing inputs use host DNS domain, LDAP DC SRV discovery, _SHORTNAME$, CN=Computers and private provisioning paths. " +
			"Missing domain/username can prompt interactively. Dry-run may read DNS SRV records, but performs no LDAP lookups, reads no passwords and makes no changes. " +
			"Live mutation remains unavailable until W20 native lifecycle qualification.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmdContext(cmd)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("start join: %w", err)
			}
			if err := qualifyWindowsJoin(opts.DryRun, qualified); err != nil {
				return err
			}
			resolved, err := resolve(ctx, opts, cmd.ErrOrStderr())
			if err != nil {
				return err
			}
			if contextErr := ctx.Err(); contextErr != nil {
				return fmt.Errorf("resolve join options: %w", contextErr)
			}
			plan, err := validate(resolved)
			if err != nil {
				return err
			}
			if contextErr := ctx.Err(); contextErr != nil {
				return fmt.Errorf("validate join options: %w", contextErr)
			}
			if opts.DryRun {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(plan)
			}
			return executeWindowsJoin(cmd, resolved, run, password)
		},
	}
	flags := cmd.Flags()
	flags.StringVar(&opts.Domain, "domain", "", "AD DNS domain (default: host DNS domain, otherwise prompt)")
	flags.StringVar(&opts.Account, "account", "", "Separate computer-style account (default: _SHORTNAME$, never the host account)")
	flags.StringVar(&opts.OU, "ou", "", "Target OU/container DN (default: CN=Computers in the domain)")
	flags.StringVar(&opts.Server, "server", "", "Owning DC DNS name (default: domain LDAP DC SRV discovery)")
	flags.StringVar(&opts.User, "user", "", "Delegated username (prompt if omitted; append @REALM if unqualified); never a password")
	flags.StringVar(&opts.Keytab, "keytab", "", "Local keytab output (default: ProgramData\\adbind-provisioning\\secrets\\adbind.keytab)")
	flags.StringVar(&opts.OwnershipRecord, "ownership-record", "", "Protected ownership output (default: ownership.json beside keytab)")
	flags.StringVar(&opts.CAFile, "tls-ca", "", "Optional local upstream CA PEM file")
	flags.StringVar(&opts.AccountGUID, "account-guid", "", "Exact existing dedicated account GUID for adoption/rotation")
	flags.StringVar(&opts.AccountSID, "account-sid", "", "Exact existing dedicated account SID for adoption/rotation")
	flags.StringVar(&opts.Resume, "resume", "", "Recorded operation ID to reconcile without password reset")
	flags.BoolVar(&opts.AdoptExisting, "adopt-existing", false, "Explicit adoption of a durably proven-owned dedicated account")
	flags.BoolVar(&opts.Rotate, "rotate", false, "Explicit coordinated dedicated account password/keytab rotation")
	flags.BoolVar(&opts.AcknowledgeAccountChange, "acknowledge-account-change", false, "Acknowledge the irreversible remote password-change boundary")
	flags.BoolVar(&opts.DryRun, "dry-run", false, "Resolve and validate options; optional DNS/domain/username discovery, no password, LDAP or mutation")
	flags.DurationVar(&opts.Timeout, "timeout", time.Minute, "Total operation deadline (one second to five minutes)")
	flags.Bool("json", false, "Emit schema-versioned JSON (dry-run always emits JSON)")
	return cmd
}

func qualifyWindowsJoin(dryRun bool, qualified func() error) error {
	if dryRun {
		return nil
	}
	return qualified()
}

func executeWindowsJoin(
	cmd *cobra.Command,
	resolved windowsjoin.Options,
	run func(context.Context, windowsjoin.Options, []byte) (windowsjoin.Result, error),
	password func(io.Writer) ([]byte, error),
) error {
	ctx := cmdContext(cmd)
	if contextErr := ctx.Err(); contextErr != nil {
		return fmt.Errorf("before reading join password: %w", contextErr)
	}
	secret, err := password(cmd.ErrOrStderr())
	defer clear(secret)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("after reading join password: %w", err)
	}
	result, runErr := run(ctx, resolved, secret)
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
}

func newWindowsJoinStatusCommand(inspect func(context.Context, windowsjoin.StatusOptions) (windowsjoin.LocalStatus, error)) *cobra.Command {
	opts := windowsjoin.StatusOptions{Timeout: defaultJoinStatusTimeout}
	cmd := &cobra.Command{
		Use: "status", Short: "Inspect protected local dedicated-account evidence without contacting AD",
		Args: cobra.NoArgs, SilenceUsage: true,
		Long: "Read-only local ownership or exact-operation inspection. Requires local elevation, creates no files, " +
			"prompts for no password and performs no AD lookups. Local evidence does not prove current AD health or replication.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmdContext(cmd)
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("inspect join status: %w", err)
			}
			if opts.OwnershipRecord == "" {
				_, ownership, err := windowsjoin.DefaultWindowsJoinPaths(windowsjoin.Options{})
				if err != nil {
					return fmt.Errorf("resolve default join ownership path: %w", err)
				}
				opts.OwnershipRecord = ownership
			}
			view, err := inspect(ctx, opts)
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
		},
	}
	cmd.Flags().StringVar(&opts.OwnershipRecord, "ownership-record", "", "Absolute protected ownership metadata path (default: ProgramData\\adbind-provisioning\\secrets\\ownership.json)")
	cmd.Flags().StringVar(&opts.OperationID, "operation-id", "", "Exact operation journal to inspect; omit for published ownership only")
	cmd.Flags().DurationVar(&opts.Timeout, "timeout", defaultJoinStatusTimeout, "Local inspection deadline (one second to 30 seconds)")
	cmd.Flags().Bool("json", false, "Output schema-versioned JSON (status always emits JSON)")
	return cmd
}

func newSPNCmd(*logging.Logger) *cobra.Command {
	cmd := unsupportedCommand("spn", "Windows host SPN management is not implemented")
	for _, name := range [...]string{"add", "list", "del"} {
		cmd.AddCommand(unsupportedCommand(name, "Windows host SPN management is not implemented"))
	}
	return cmd
}

func newServiceCmd(logger *logging.Logger) *cobra.Command {
	cmd := &cobra.Command{Use: "service", Short: "Manage the Windows proxy service"}
	cmd.AddCommand(newEnableCmd(logger))
	bind := func(op func(context.Context, *logging.Logger, windowsinstall.ManageOptions) (windowsinstall.ServiceView, error)) serviceOperation {
		return func(ctx context.Context, opts windowsinstall.ManageOptions) (windowsinstall.ServiceView, error) {
			return op(ctx, logger, opts)
		}
	}
	inspect := bind(windowsinstall.Inspect)
	cmd.AddCommand(newManageCommand("disable", bind(windowsinstall.Disable)), newManageCommand("show", inspect),
		newManageCommand("restart", bind(windowsinstall.Restart)), newManageCommand("status", inspect),
		newLogCommand(inspect, servicelog.Query))
	return cmd
}

func newEnableCmd(logger *logging.Logger) *cobra.Command {
	return newEnableCommand(func(ctx context.Context, opts windowsinstall.Options) (windowsinstall.Result, error) {
		return windowsinstall.Enable(ctx, logger, opts)
	})
}

func newEnableCommand(enable func(context.Context, windowsinstall.Options) (windowsinstall.Result, error)) *cobra.Command {
	opts := windowsinstall.Options{Name: defaultWindowsServiceName, Timeout: defaultServiceCommandTimeout}
	cmd := &cobra.Command{
		Use: "enable", Short: "Transactionally provision and verify the Windows service", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			result, err := enable(cmdContext(cmd), opts)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	flags := cmd.Flags()
	flags.Bool("json", false, "Output schema-versioned JSON (enable always emits JSON)")
	flags.StringVar(&opts.Name, "name", defaultWindowsServiceName, "Owned service instance name (distinct names use isolated known-folder roots)")
	flags.StringVar(&opts.Config, "config", "", "Absolute source Windows proxy configuration")
	flags.StringVar(&opts.Binary, "binary", "", "Absolute source adbind Windows executable")
	flags.StringVar(&opts.Keytab, "keytab", "", "Explicit source keytab replacement; omit only for an already provisioned keytab")
	flags.StringVar(&opts.Principal, "principal", "", "Explicit fully qualified principal present in the keytab")
	flags.BoolVar(&opts.AcknowledgeAuthRaceRisk, "acknowledge-auth-race-risk", false, "Acknowledge parallel password-check lockout/load risks")
	flags.BoolVar(&opts.AcknowledgePasswordCacheRisk, "acknowledge-password-cache-risk", false, "Acknowledge opt-in credential cache risks")
	flags.BoolVar(&opts.Firewall, "firewall", false, "Opt in to narrowly scoped inbound firewall provisioning")
	flags.BoolVar(&opts.DryRun, "dry-run", false, "Inspect inputs and ownership without modifying the host or contacting AD")
	flags.BoolVar(&opts.RequireReady, "require-ready", false, "Require fully ready listeners, DC roles and logging within the deadline")
	flags.DurationVar(&opts.Timeout, "timeout", defaultServiceCommandTimeout, "Provisioning deadline (at most 30 seconds)")
	return cmd
}
