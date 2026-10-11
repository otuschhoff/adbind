package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/otuschhoff/adbind/internal/releasepkg"
)

func main() {
	source := flag.String("source-dir", ".", "Checkout with explicitly whitelisted operator text")
	input := flag.String("artifact-dir", "dist/windows-amd64", "Directory containing only adbind.exe, adctl.exe and their sbom.<command>.cdx.json files")
	output := flag.String("output-dir", "dist", "Release ZIP destination")
	version := flag.String("version", "", "Requested version embedded in both executables")
	validate := flag.Bool("validate-version", false, "Validate version without reading or writing files")
	flag.Parse()
	var err error
	if flag.NArg() != 0 {
		err = fmt.Errorf("unexpected positional arguments")
	} else if *validate {
		err = releasepkg.ValidateVersion(*version)
	} else {
		var path string
		path, err = releasepkg.Build(*source, *input, *output, *version)
		if err == nil {
			fmt.Println(path)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
