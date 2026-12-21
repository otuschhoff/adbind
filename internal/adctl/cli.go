// Package adctl implements the adctl administration command.
package adctl

import (
	"context"
	"fmt"
	"log"
	"os"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/internal/diagsignal"
	"github.com/otuschhoff/adbind/internal/dnsdiag"
	"github.com/otuschhoff/adbind/internal/krbdiag"
	"github.com/otuschhoff/adbind/pkg/logging"
)

// Main executes the adctl CLI with the linked release version and returns the process exit code.
//
//nolint:nonamedreturns // Named return lets deferred panic recovery set exitCode = 1.
func Main(version string) (exitCode int) {
	logger := logging.NewStartupLogger(true)
	defer func() {
		if recovered := recover(); recovered != nil {
			_, _ = fmt.Fprintf(os.Stderr, "Error: unexpected panic: %v\n", recovered)
			exitCode = 1
		}
		logger.DrainStartup()
	}()

	exitCode = diagsignal.Run(func(ctx context.Context) int {
		if err := newControlCommandWithVersion(logger, version).ExecuteContext(ctx); err != nil {
			log.Printf("Error: %v", err)
			return commandExitCode(err)
		}
		return 0
	})
	return exitCode
}

func cmdContext(cmd *cobra.Command) context.Context {
	if cmd != nil && cmd.Context() != nil {
		return cmd.Context()
	}
	return context.Background()
}

func newControlCommand(appLogger *logging.Logger) *cobra.Command {
	return newControlCommandWithVersion(appLogger, "dev")
}

func newControlCommandWithVersion(appLogger *logging.Logger, version string) *cobra.Command {
	rootCmd := &cobra.Command{
		Use:           "adctl",
		Short:         "Active Directory control tool for adbind",
		Long:          "adctl performs host lifecycle and Active Directory management actions for adbind-managed systems.",
		SilenceUsage:  true,
		SilenceErrors: true,
		Version:       version,
	}

	rootCmd.AddCommand(newJoinCmd(appLogger))
	rootCmd.AddCommand(newSPNCmd(appLogger))
	rootCmd.AddCommand(newPKICmd(appLogger))
	rootCmd.AddCommand(krbdiag.NewCommand(appLogger))
	rootCmd.AddCommand(dnsdiag.NewCommand(appLogger))
	addPlatformCommands(appLogger, rootCmd)

	return rootCmd
}
