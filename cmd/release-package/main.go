package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/otuschhoff/adbind/internal/releasepkg"
)

func main() {
	source := flag.String("source-dir", ".", "Checkout with explicitly whitelisted operator text")
	input := flag.String("artifact-dir", "", "Directory containing only two target executables and their sbom.<command>.cdx.json files (default dist/<target>)")
	output := flag.String("output-dir", "dist", "Release ZIP destination")
	version := flag.String("version", "", "Requested version embedded in both executables")
	target := flag.String("target", "windows-amd64", "Package target: windows-amd64, linux-amd64 or linux-arm64")
	validate := flag.Bool("validate-version", false, "Validate version without reading or writing files")
	flag.Parse()
	var err error
	if flag.NArg() != 0 {
		err = fmt.Errorf("unexpected positional arguments")
	} else if *validate {
		err = releasepkg.ValidateVersion(*version)
	} else if err = releasepkg.ValidateTarget(*target); err != nil {
	} else {
		if *input == "" {
			*input = "dist/" + *target
		}
		var path string
		if *target == "windows-amd64" {
			path, err = releasepkg.Build(*source, *input, *output, *version)
		} else {
			path, err = releasepkg.BuildLinux(*source, *input, *output, *version, *target)
		}
		if err == nil {
			fmt.Println(path)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
