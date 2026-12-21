// Command adbind runs the Active Directory winbindd/proxy daemon.
package main

import (
	"os"

	"github.com/otuschhoff/adbind/internal/adbind"
)

var version = "v0.23.69+dev"

func main() {
	os.Exit(adbind.Main(version))
}
