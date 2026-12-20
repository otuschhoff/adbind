package adctl

import (
	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func addPlatformCommands(logger *logging.Logger, cmd *cobra.Command) {
	cmd.AddCommand(newServiceCmd(logger))
}
