package librarycontract

import (
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestNoCompatImports(t *testing.T) {
	const prefix = "github.com/otuschhoff/adbind/ad/compat"
	root := libraryRoot(t)
	cmd := exec.CommandContext(t.Context(), "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--", "*.go")
	cmd.Dir = root
	output, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	for name := range strings.SplitSeq(string(output), "\x00") {
		if name == "" {
			continue
		}
		if strings.HasPrefix(name, "ad/compat/") {
			t.Errorf("%s reintroduces the retired compatibility tree", name)
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				t.Errorf("%s imports %s: use a supported SDK API or a daemon-owned implementation", name, path)
			}
		}
	}
}
