package librarycontract

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDNSCompatibleExportedSurface(t *testing.T) {
	root := libraryRoot(t)
	for _, platform := range []string{"linux", "windows"} {
		t.Run(platform, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "go", "list", "-json",
				"./pkg/dns", "./pkg/dcrouter", "./pkg/domain/discovery",
				sdkModule+"/dns", sdkModule+"/addns", sdkModule+"/discovery")
			command.Dir = root
			command.Env = libraryEnvironment(map[string]string{"GOOS": platform, "CGO_ENABLED": "0",
				"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off"})
			body, err := command.CombinedOutput()
			if err != nil {
				t.Fatalf("exported DNS inventory: %v\n%s", err, body)
			}
			packages, err := readPackageStream(body)
			if err != nil {
				t.Fatal(err)
			}
			if len(packages) != 6 {
				t.Fatal("incomplete frozen DNS/discovery package inventory", len(packages))
			}
			surface := make(map[string][]string)
			for _, pkg := range packages {
				key := pkg.ImportPath
				if key == sdkModule+"/addns" {
					// Preserve D3 while separately checking the approved additions.
					key = sdkModule + "/dns/" + "ad"
				}
				for _, name := range pkg.GoFiles {
					source, err := inspectSource(filepath.Join(pkg.Dir, name), name)
					if err != nil {
						t.Fatal(err)
					}
					for _, declaration := range source.API {
						if pkg.ImportPath == sdkModule+"/addns" {
							var omit bool
							declaration, omit, err = historicalADNSDeclaration(declaration)
							if err != nil {
								t.Fatal(err)
							}
							if omit {
								continue
							}
						}
						surface[key] = append(surface[key], declaration)
					}
				}
				slices.Sort(surface[key])
			}
			body, err = json.Marshal(surface)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(body)
			got := hex.EncodeToString(digest[:])
			const want = "9d58ab12a275c53b8b94dd4b9a81f68a28286e36844aeebed6c8ad2929f726f0"
			if got != want {
				t.Fatalf("D3 frozen DNS/discovery exported inventory: got %s, want %s", got, want)
			}
		})
	}
}

func historicalADNSDeclaration(declaration string) (string, bool, error) {
	if declaration == "type BootstrapMethod string" ||
		declaration == "const (\n\tBootstrapExplicit BootstrapMethod = \"explicit\"\n\tBootstrapOS       BootstrapMethod = \"os\"\n)" {
		return "", true, nil
	}
	if !strings.HasPrefix(declaration, "type Options struct {") {
		return declaration, false, nil
	}
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, "", "package facade\n"+declaration, 0)
	if err != nil {
		return "", false, err
	}
	spec := file.Decls[0].(*ast.GenDecl).Specs[0].(*ast.TypeSpec)
	fields := spec.Type.(*ast.StructType).Fields
	for i, field := range fields.List {
		if len(field.Names) != 1 || field.Names[0].Name != "BootstrapMethods" {
			continue
		}
		array, ok := field.Type.(*ast.ArrayType)
		if !ok || array.Len != nil {
			return "", false, fmt.Errorf("unexpected bootstrap policy field type")
		}
		element, ok := array.Elt.(*ast.Ident)
		if !ok || element.Name != "BootstrapMethod" {
			return "", false, fmt.Errorf("unexpected bootstrap policy element type")
		}
		fields.List = append(fields.List[:i], fields.List[i+1:]...)
		var output bytes.Buffer
		if err := format.Node(&output, set, file.Decls[0]); err != nil {
			return "", false, err
		}
		body, err := format.Source([]byte("package facade\n" + strings.ReplaceAll(output.String(), "\n\n", "\n")))
		if err != nil {
			return "", false, err
		}
		return strings.TrimSpace(strings.TrimPrefix(string(body), "package facade")), false, nil
	}
	return "", false, fmt.Errorf("approved bootstrap policy field absent")
}

func dnsDelegationError(body []byte, function, delegate string) error {
	file, err := parser.ParseFile(token.NewFileSet(), "", body, 0)
	if err != nil {
		return err
	}
	for _, declaration := range file.Decls {
		fn, ok := declaration.(*ast.FuncDecl)
		if !ok || fn.Name.Name != function {
			continue
		}
		found, ownWorkers := false, false
		ast.Inspect(fn.Body, func(node ast.Node) bool {
			if _, ok := node.(*ast.GoStmt); ok {
				ownWorkers = true
			}
			if call, ok := node.(*ast.CallExpr); ok {
				if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
					if owner, ok := selector.X.(*ast.Ident); ok {
						found = found || owner.Name+"."+selector.Sel.Name == delegate
					}
				}
			}
			return true
		})
		if !found || ownWorkers {
			return fmt.Errorf("%s must delegate %s without a separate worker engine", function, delegate)
		}
		return nil
	}
	return fmt.Errorf("missing DNS delegate function %s", function)
}

func TestDNSSharedMechanicsDelegation(t *testing.T) {
	root := libraryRoot(t)
	for _, check := range []struct{ file, function, delegate string }{
		{"pkg/dns/resolver.go", "LookupHost", "r.lookupWireHost"},
		{"pkg/dns/resolver.go", "LookupSRV", "r.lookupWireSRV"},
		{"pkg/dns/resolver.go", "LookupAddr", "r.lookupWireAddr"},
		{"pkg/dns/wire.go", "exchangeWire", "core.Exchange"},
		{"ad/dns/client.go", "query", "dnswire.Race"},
		{"ad/dns/lookup.go", "answerData", "dnswire.Answers"},
		{"ad/internal/dnsclient/wire.go", "lookupWireTiers", "dnswire.Race"},
		{"ad/internal/dnsclient/wire.go", "Exchange", "dnswire.Answers"},
		{"ad/internal/dnsclient/wire.go", "exchangeOnce", "dnswire.Exchange"},
	} {
		body, err := os.ReadFile(filepath.Join(root, check.file))
		if err != nil {
			t.Fatal(err)
		}
		if err := dnsDelegationError(body, check.function, check.delegate); err != nil {
			t.Fatal(check.file, err)
		}
	}
	paths, err := filepath.Glob(filepath.Join(root, "pkg", "dns", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if selector, ok := node.(*ast.SelectorExpr); ok {
				if owner, ok := selector.X.(*ast.Ident); ok && owner.Name == "net" &&
					(selector.Sel.Name == "Resolver" || selector.Sel.Name == "DefaultResolver") {
					t.Error(path, "root DNS wrapper must not retain a separate system query engine")
				}
			}
			return true
		})
		for _, imp := range file.Imports {
			if imp.Path.Value == `"`+sdkModule+`/addns"` {
				t.Error(path, "application topology must not acquire a competing DNS facade owner")
			}
		}
	}
}

func TestDNSDelegationRejectionControls(t *testing.T) {
	for _, check := range []struct {
		body string
		ok   bool
	}{
		{"package p; func query() { dnswire.Race() }", true},
		{"package p; func query() { other.Race() }", false},
		{"package p; func query() { go attempt(); dnswire.Race() }", false},
		{"package p; func other() { dnswire.Race() }", false},
		{"package p; func query(", false},
	} {
		err := dnsDelegationError([]byte(check.body), "query", "dnswire.Race")
		if (err == nil) != check.ok {
			t.Fatal("DNS delegation control", check.body, err)
		}
	}
}
