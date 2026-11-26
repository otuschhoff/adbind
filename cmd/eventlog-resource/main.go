// Package main regenerates or verifies the Windows event-log message resources.
package main

import (
	"errors"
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
	if err := updateResources(*directory, *check); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func updateResources(directory string, check bool) error {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return fmt.Errorf("open resource directory: %w", err)
	}
	updateErr := writeOrCheckResources(root, directory, check)
	return errors.Join(updateErr, root.Close())
}

func writeOrCheckResources(root *os.Root, directory string, check bool) error {
	for _, arch := range []string{"amd64", "arm64", "386"} {
		body, err := eventresource.Object(arch, logging.EventLegacy, logging.EventSink)
		if err != nil {
			return fmt.Errorf("generate event resource for %s: %w", arch, err)
		}
		name := "provider_windows_" + arch + ".syso"
		if check {
			var actual []byte
			actual, err = root.ReadFile(name)
			if err == nil && string(actual) != string(body) {
				err = fmt.Errorf("resource %s is out of date", filepath.Join(directory, name))
			}
		} else {
			err = root.WriteFile(name, body, 0o644)
		}
		if err != nil {
			return fmt.Errorf("access event resource %s: %w", name, err)
		}
	}
	return nil
}
