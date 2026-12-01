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

func TestNoNewCompatImports(t *testing.T) {
	const prefix = "github.com/otuschhoff/adbind/ad/compat"
	allowed := map[string]string{
		"pkg/krb5/client_cache.go":                 "credential",
		"pkg/krb5/config_builder.go":               "credential",
		"pkg/krb5/gssapi_client.go":                "credential",
		"pkg/krb5/service.go":                      "credential",
		"pkg/krb5/ticket_cache.go":                 "credential",
		"pkg/krb5/types.go":                        "credential",
		"pkg/ldaptransport/transport.go":           "ldaptransport",
		"pkg/sspimachine/native_bridge_windows.go": "sspi",
	}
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
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(root, name), nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			if path != prefix && !strings.HasPrefix(path, prefix+"/") {
				continue
			}
			if leaf, ok := allowed[name]; !ok || path != prefix+"/"+leaf {
				t.Errorf("%s imports %s: use a supported SDK API or a daemon-owned implementation", name, path)
			}
		}
	}
}
