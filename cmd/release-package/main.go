// Package main assembles and verifies platform release archives.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/otuschhoff/adbind/internal/releasepkg"
	"github.com/otuschhoff/adbind/pkg/logging"
)

func main() {
	os.Exit(packageMain())
}

func packageMain() int {
	logger := logging.NewStartupLogger(false)
	defer logger.DrainStartup()
	if err := run(logger, os.Args[1:], os.Stdout, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func run(appLogger *logging.Logger, args []string, stdout, stderr io.Writer) error {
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
		return fmt.Errorf("parse release package flags: %w", err)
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
		return printQuerySupport(stdout, *source)
	case *verifyQuery:
		return releaseError("verify query support catalog", releasepkg.VerifyQuerySupport(*source))
	case *validate:
		return releaseError("validate release version", releasepkg.ValidateVersion(*version))
	case *finalize:
		return releaseError("finalize release delivery", releasepkg.FinalizeDelivery(appLogger, *source, *output, *version))
	case *verify:
		return releaseError("verify release delivery", releasepkg.VerifyDelivery(appLogger, *source, *output, *version))
	case *list:
		return printDeliveryFiles(stdout, *version, *target, *output)
	}
	return buildPackage(appLogger, stdout, *source, *input, *output, *version, *target)
}

func releaseError(operation string, err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", operation, err)
}

func printQuerySupport(stdout io.Writer, source string) error {
	body, err := releasepkg.QuerySupport(source)
	if err != nil {
		return fmt.Errorf("generate query support catalog: %w", err)
	}
	n, err := stdout.Write(body)
	if err == nil && n != len(body) {
		err = io.ErrShortWrite
	}
	return releaseError("write query support catalog", err)
}

func printDeliveryFiles(stdout io.Writer, version, target, output string) error {
	names, err := releasepkg.DeliveryFiles(version, target)
	if err != nil {
		return fmt.Errorf("list release delivery files: %w", err)
	}
	for _, name := range names {
		if _, err := fmt.Fprintln(stdout, filepath.ToSlash(filepath.Join(output, name))); err != nil {
			return fmt.Errorf("write release delivery path: %w", err)
		}
	}
	return nil
}

func buildPackage(appLogger *logging.Logger, stdout io.Writer, source, input, output, version, target string) error {
	if target == "" {
		target = "windows-amd64"
	}
	if err := releasepkg.ValidateTarget(target); err != nil {
		return fmt.Errorf("validate release target: %w", err)
	}
	if input == "" {
		input = "dist/" + target
	}
	var path string
	var err error
	if target == "windows-amd64" {
		path, err = releasepkg.Build(source, input, output, version)
	} else {
		path, err = releasepkg.BuildLinux(appLogger, source, input, output, version, target)
	}
	if err != nil {
		return fmt.Errorf("build release package: %w", err)
	}
	if _, err := fmt.Fprintln(stdout, path); err != nil {
		return fmt.Errorf("write release package path: %w", err)
	}
	return nil
}
