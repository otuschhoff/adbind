// Package main regenerates or verifies the Windows event-log message resources.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/otuschhoff/adbind/internal/eventresource"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func main() {
	directory := flag.String("output-dir", "pkg/logging", "Directory for reproducible Windows message resources")
	check := flag.Bool("check", false, "Verify checked-in resources without changing them")
	flag.Parse()
	if flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "unexpected resource generator arguments")
		os.Exit(1)
	}
	for _, arch := range []string{"amd64", "arm64", "386"} {
		body, err := eventresource.Object(arch, logging.EventLegacy, logging.EventSink)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		path := filepath.Join(*directory, "provider_windows_"+arch+".syso")
		if *check {
			var actual []byte
			actual, err = os.ReadFile(path)
			if err == nil && string(actual) != string(body) {
				err = fmt.Errorf("resource %s is out of date", path)
			}
		} else {
			err = os.WriteFile(path, body, 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
