// Package main assembles and verifies platform release archives.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/otuschhoff/adbind/internal/releasepkg"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil && err != flag.ErrHelp {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("release-package", flag.ContinueOnError)
	flags.SetOutput(stderr)
	source := flags.String("source-dir", ".", "Checkout with explicitly whitelisted operator text")
	input := flags.String("artifact-dir", "", "Directory containing only two target executables and their SBOMs (default dist/<target>)")
	output := flags.String("output-dir", "dist", "Release ZIP or complete delivery directory")
	version := flags.String("version", "", "Requested version embedded in both executables")
	target := flags.String("target", "", "Package target (default windows-amd64), or delivery file group (default all)")
	validate := flags.Bool("validate-version", false, "Validate version without reading or writing files")
	finalize := flags.Bool("finalize-delivery", false, "Validate complete delivery and atomically write SHA256SUMS")
	verify := flags.Bool("verify-delivery", false, "Verify complete delivery, checksums and canonical archives without writes")
	list := flags.Bool("delivery-files", false, "Print exact delivery paths without reading or writing files")
	query := flags.Bool("query-support", false, "Print sanitized canonical Linux query support from frozen references")
	verifyQuery := flags.Bool("verify-query-support", false, "Verify the published Linux query support catalog without writes")
	if err := flags.Parse(args); err != nil {
		return err
	}
	modes := 0
	for _, enabled := range []bool{*validate, *finalize, *verify, *list, *query, *verifyQuery} {
		if enabled {
			modes++
		}
	}
	if modes > 1 || ((*finalize || *verify) && *target != "") {
		return fmt.Errorf("select one mode; delivery validation requires all targets")
	}
	if flags.NArg() != 0 {
		return fmt.Errorf("unexpected positional arguments")
	}
	if (*query || *verifyQuery) && (*target != "" || *version != "" || *input != "") {
		return fmt.Errorf("query support is source metadata, not a target/version artifact")
	}
	switch {
	case *query:
		body, err := releasepkg.QuerySupport(*source)
		if err != nil {
			return err
		}
		_, err = stdout.Write(body)
		return err
	case *verifyQuery:
		return releasepkg.VerifyQuerySupport(*source)
	case *validate:
		return releasepkg.ValidateVersion(*version)
	case *finalize:
		return releasepkg.FinalizeDelivery(*source, *output, *version)
	case *verify:
		return releasepkg.VerifyDelivery(*source, *output, *version)
	case *list:
		names, err := releasepkg.DeliveryFiles(*version, *target)
		if err != nil {
			return err
		}
		for _, name := range names {
			if _, err := fmt.Fprintln(stdout, filepath.ToSlash(filepath.Join(*output, name))); err != nil {
				return err
			}
		}
		return nil
	}
	if *target == "" {
		*target = "windows-amd64"
	}
	if err := releasepkg.ValidateTarget(*target); err != nil {
		return err
	}
	if *input == "" {
		*input = "dist/" + *target
	}
	var path string
	var err error
	if *target == "windows-amd64" {
		path, err = releasepkg.Build(*source, *input, *output, *version)
	} else {
		path, err = releasepkg.BuildLinux(*source, *input, *output, *version, *target)
	}
	if err == nil {
		_, err = fmt.Fprintln(stdout, path)
	}
	return err
}
