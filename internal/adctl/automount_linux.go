//go:build linux

package adctl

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
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

func addPlatformCommands(appLogger *logging.Logger, root *cobra.Command) {
	root.AddCommand(newAutomountCommand(appLogger, automountCommandDependencies{
		root: func() bool { return os.Geteuid() == 0 },
		plan: func(ctx context.Context, cfg *config.Config, path string) (automount.LivePlanResult, error) {
			g, err := automount.ReadLiveGeneration(ctx, appLogger, cfg, path)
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

func newAutomountCommand(appLogger *logging.Logger, deps automountCommandDependencies) *cobra.Command {
	parent := &cobra.Command{Use: "automount", Short: "Plan or remove adbind-owned systemd automount units"}
	parent.AddCommand(
		newAutomountSubcommand(appLogger, deps, "plan", "Read live AD and inspect local state without modifying units or the manager"),
		newAutomountSubcommand(appLogger, deps, "cleanup", "Remove only manifest-owned inactive units; stop the daemon first"),
	)
	return parent
}

const maxAutomountConfigBytes = 1 << 20

func newAutomountSubcommand(appLogger *logging.Logger, deps automountCommandDependencies, operation, description string) *cobra.Command {
	var path string
	cmd := &cobra.Command{
		Use: operation, Short: description, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !deps.root() {
				return errors.New("automount administration requires root")
			}
			absolute, err := filepath.Abs(path)
			if err != nil {
				return fmt.Errorf("resolve automount configuration path: %w", err)
			}
			body, err := netutil.ReadRegularFile(absolute, maxAutomountConfigBytes)
			if err != nil {
				return fmt.Errorf("read automount configuration: %w", err)
			}
			defer clear(body)
			ctx := cmdContext(cmd)
			if operation == "cleanup" {
				result, cleanupErr := runAutomountCleanup(ctx, appLogger, deps, body)
				if cleanupErr != nil {
					return cleanupErr
				}
				return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
			}
			result, planErr := runAutomountPlan(ctx, appLogger, deps, absolute, body)
			if planErr != nil {
				return planErr
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
		},
	}
	cmd.Flags().StringVar(&path, "config", "config.yaml", "Path to adbind configuration")
	return cmd
}

// Keep private manifest data and raw effective properties out of CLI output.
type automountCleanupOutput struct {
	State   string `json:"state"`
	Removed int    `json:"removed_units"`
	Reloads uint64 `json:"reloads"`
}

func runAutomountCleanup(ctx context.Context, appLogger *logging.Logger, deps automountCommandDependencies, body []byte) (automountCleanupOutput, error) {
	cfg, err := config.ParseOfflineConfigPlan(appLogger, body)
	if err != nil {
		return automountCleanupOutput{}, fmt.Errorf("parse offline automount configuration: %w", err)
	}
	if cfg.Profile() != config.LinuxWinbindProfile {
		return automountCleanupOutput{}, config.ErrRuntimeUnsupported
	}
	result, err := deps.cleanup(ctx)
	if err != nil {
		return automountCleanupOutput{}, err
	}
	return automountCleanupOutput{State: result.State, Removed: result.ChangedUnits, Reloads: result.Reloads}, nil
}

func runAutomountPlan(ctx context.Context, appLogger *logging.Logger, deps automountCommandDependencies, path string, body []byte) (automount.LivePlanResult, error) {
	cfg, err := config.ParseRuntimeConfigPlan(appLogger, body)
	if err != nil {
		return automount.LivePlanResult{}, fmt.Errorf("parse automount runtime configuration: %w", err)
	}
	if !cfg.AutomountSyncEnabled() {
		return automount.LivePlanResult{}, errors.New("automount plan requires automount_sync.enabled: true")
	}
	return deps.plan(ctx, cfg, path)
}
