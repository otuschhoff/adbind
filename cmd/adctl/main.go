// Package main provides the adctl administration command.
package main

import (
	"os"

	"github.com/otuschhoff/adbind/internal/adctl"
)

var version = "v0.23.84+dev"

func main() {
	os.Exit(adctl.Main(version))
}
