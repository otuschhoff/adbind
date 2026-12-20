// Command adbench runs synthetic component latency/resource benchmarks and analyzes strace/benchmark results.
package main

import (
	"os"

	"github.com/otuschhoff/adbind/internal/adbench"
)

func main() {
	os.Exit(adbench.Main())
}
