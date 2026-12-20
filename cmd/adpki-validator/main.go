// Command adpki-validator runs the standalone AD CS SPN-to-SAN certificate request validator daemon.
package main

import (
	"os"

	"github.com/otuschhoff/adbind/internal/adpkivalidator"
)

func main() {
	os.Exit(adpkivalidator.Main())
}
