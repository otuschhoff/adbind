package main

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/servicelog"
	"github.com/otuschhoff/adbind/pkg/windowsinstall"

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
	return unsupportedCommand("join", "Windows AD join/reset is not supported; service enable requires an existing keytab")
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
