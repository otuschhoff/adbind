//go:build !windows && !linux

package main

import (
	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func addPlatformCommands(*logging.Logger, *cobra.Command) {}
