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
		"cmd/krbdiag/kdc_test.go":                  "kdc",
		"pkg/dcrouter/persist.go":                  "router",
		"pkg/dcrouter/router.go":                   "router",
		"pkg/dcrouter/site_state.go":               "router",
		"pkg/dcrouter/site_state_test.go":          "router",
		"pkg/dns/persistence_failure_test.go":      "dns",
		"pkg/dns/resolver_service_test.go":         "dns",
		"pkg/dns/server_tier.go":                   "dns",
		"pkg/dns/singleflight_test.go":             "dns",
		"pkg/dns/types.go":                         "dns",
		"pkg/dns/wire.go":                          "dns",
		"pkg/keytabutil/metadata.go":               "keytab",
		"pkg/keytabutil/principal_test.go":         "keytab",
		"pkg/krb5/client_cache.go":                 "credential",
		"pkg/krb5/config_builder.go":               "credential",
		"pkg/krb5/context.go":                      "kdc",
		"pkg/krb5/gssapi_client.go":                "credential",
		"pkg/krb5/proxy_service.go":                "kdc",
		"pkg/krb5/ticket_cache.go":                 "credential",
		"pkg/krb5/types.go":                        "credential",
		"pkg/ldap/searcher.go":                     "ldapread",
		"pkg/ldapquery/executor.go":                "ldapread",
		"pkg/ldaptransport/transport.go":           "ldaptransport",
		"pkg/ldaputil/bounded.go":                  "ldapread",
		"pkg/ldaputil/context.go":                  "ldapread",
		"pkg/netutil/files.go":                     "keytab",
		"pkg/netutil/files_unix.go":                "keytab",
		"pkg/netutil/files_windows.go":             "keytab",
		"pkg/sspimachine/bindings.go":              "sspi",
		"pkg/sspimachine/native_bridge_windows.go": "sspi",
		"pkg/sspimachine/records.go":               "sspi",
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
			if name == "pkg/krb5/service.go" && (path == prefix+"/credential" || path == prefix+"/keytab") {
				continue
			}
			if leaf, ok := allowed[name]; !ok || path != prefix+"/"+leaf {
				t.Errorf("%s imports %s: use a supported SDK API or a daemon-owned implementation", name, path)
			}
		}
	}
}
