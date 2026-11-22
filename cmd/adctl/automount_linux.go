//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/automount"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func addPlatformCommands(root *cobra.Command) {
	root.AddCommand(newAutomountCommand(automountCommandDependencies{
		root: func() bool { return os.Geteuid() == 0 },
		plan: func(ctx context.Context, cfg *config.Config, path string) (automount.LivePlanResult, error) {
			g, err := automount.ReadLiveGeneration(ctx, cfg, path)
			if err != nil {
				return automount.LivePlanResult{}, fmt.Errorf("read automount generation: %w", err)
			}
			return automount.LivePlan(ctx, g)
		},
		cleanup: automount.Cleanup,
	}))
}

type automountCommandDependencies struct {
	root    func() bool
	plan    func(context.Context, *config.Config, string) (automount.LivePlanResult, error)
	cleanup func(context.Context) (automount.ReconcileResult, error)
}

func newAutomountCommand(deps automountCommandDependencies) *cobra.Command {
	parent := &cobra.Command{Use: "automount", Short: "Plan or remove adbind-owned systemd automount units"}
	for _, operation := range []string{"plan", "cleanup"} {
		var path string
		cmd := &cobra.Command{
			Use: operation, Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if !deps.root() {
					return errors.New("automount administration requires root")
				}
				absolute, err := filepath.Abs(path)
				if err != nil {
					return fmt.Errorf("resolve automount configuration path: %w", err)
				}
				body, err := netutil.ReadRegularFile(absolute, 1<<20)
				if err != nil {
					return fmt.Errorf("read automount configuration: %w", err)
				}
				defer clear(body)
				if operation == "cleanup" {
					cfg, parseErr := config.ParseOfflineConfigPlan(body)
					if parseErr != nil {
						return fmt.Errorf("parse offline automount configuration: %w", parseErr)
					}
					if cfg.Profile() != config.LinuxWinbindProfile {
						return config.ErrRuntimeUnsupported
					}
					result, depsCleanupErr := deps.cleanup(cmd.Context())
					if depsCleanupErr != nil {
						return depsCleanupErr
					}
					// Do not export private manifest data or raw effective properties.
					return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
						State   string `json:"state"`
						Removed int    `json:"removed_units"`
						Reloads uint64 `json:"reloads"`
					}{result.State, result.ChangedUnits, result.Reloads})
				}
				cfg, err := config.ParseRuntimeConfigPlan(body)
				if err != nil {
					return fmt.Errorf("parse automount runtime configuration: %w", err)
				}
				if !cfg.AutomountSyncEnabled() {
					return errors.New("automount plan requires automount_sync.enabled: true")
				}
				result, err := deps.plan(cmd.Context(), cfg, absolute)
				if err != nil {
					return err
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
			},
		}
		if operation == "plan" {
			cmd.Short = "Read live AD and inspect local state without modifying units or the manager"
		} else {
			cmd.Short = "Remove only manifest-owned inactive units; stop the daemon first"
		}
		cmd.Flags().StringVar(&path, "config", "config.yaml", "Path to adbind configuration")
		parent.AddCommand(cmd)
	}
	return parent
}
