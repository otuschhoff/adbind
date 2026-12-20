// Command strace-decode parses wbinfo strace logs and prints decoded packets.
package main

import (
	"os"

	"github.com/otuschhoff/adbind/internal/stracedecode"
)

func main() {
	os.Exit(stracedecode.Main())
}
