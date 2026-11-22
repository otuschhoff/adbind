package librarycontract

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

var baselinePackages = []string{
	"pkg/dns", "pkg/dcrouter", "pkg/domain/discovery", "pkg/keytabutil",
	"pkg/krb5", "pkg/ldaptransport", "pkg/ldaputil", "pkg/ldapclient",
	"pkg/ldapquery", "pkg/domaininfo", "pkg/domain",
}

type listedModule struct {
	Path, Version string
	Replace       *listedModule
}

type listedPackage struct {
	ImportPath, Name, Dir, ForTest               string
	GoFiles, CgoFiles, TestGoFiles, XTestGoFiles []string
	Imports, Deps, TestImports, XTestImports     []string
	Module                                       *listedModule
}

type sourceContract struct {
	File    string   `json:"file"`
	API     []string `json:"api,omitempty"`
	Globals []string `json:"globals,omitempty"`
	Init    bool     `json:"init,omitempty"`
	GoLines []int    `json:"go_statement_lines,omitempty"`
	Tests   []string `json:"test_functions,omitempty"`
}

type packageContract struct {
	Path          string           `json:"path"`
	Production    []string         `json:"production_imports"`
	Closure       []string         `json:"production_closure"`
	Tests         []string         `json:"test_imports"`
	ExternalTests []string         `json:"external_test_imports"`
	Sources       []sourceContract `json:"sources"`
}

type platformContract struct {
	GOOS, GOARCH       string
	CGOEnabled         bool
	Packages           []packageContract
	TestGraph          []listedPackage
	MaintainedPackages int
	Callers            map[string][]string
}

type libraryInventory struct {
	SchemaVersion int
	SourceCommit  string
	WorktreeDirty bool
	GoVersion     string
	Platforms     []platformContract
}

func inspectSource(path, name string) (sourceContract, error) {
	result := sourceContract{File: name}
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, path, nil, 0)
	if err != nil {
		return result, err
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if statement, ok := node.(*ast.GoStmt); ok {
			result.GoLines = append(result.GoLines, set.Position(statement.Pos()).Line)
		}
		return true
	})
	for _, declaration := range file.Decls {
		switch value := declaration.(type) {
		case *ast.FuncDecl:
			if value.Name.Name == "init" && value.Recv == nil {
				result.Init = true
			}
			if value.Recv == nil && (strings.HasPrefix(value.Name.Name, "Test") ||
				strings.HasPrefix(value.Name.Name, "Benchmark") || strings.HasPrefix(value.Name.Name, "Fuzz")) {
				result.Tests = append(result.Tests, value.Name.Name)
			}
			value.Body = nil
		case *ast.GenDecl:
			if value.Tok == token.VAR {
				for _, spec := range value.Specs {
					values, ok := spec.(*ast.ValueSpec)
					if !ok {
						return result, fmt.Errorf("unexpected variable declaration in %s: %T", name, spec)
					}
					for _, identifier := range values.Names {
						result.Globals = append(result.Globals, identifier.Name)
					}
				}
			}
		}
	}
	if strings.HasSuffix(name, "_test.go") {
		return result, nil
	}
	ast.FileExports(file)
	for _, declaration := range file.Decls {
		var output bytes.Buffer
		if err := format.Node(&output, set, declaration); err != nil {
			return result, err
		}
		result.API = append(result.API, output.String())
	}
	return result, nil
}

func readPackageStream(body []byte) ([]listedPackage, error) {
	var result []listedPackage
	decoder := json.NewDecoder(bytes.NewReader(body))
	for {
		var value listedPackage
		if err := decoder.Decode(&value); err == io.EOF {
			return result, nil
		} else if err != nil {
			return nil, err
		}
		if value.ImportPath == "" {
			return nil, fmt.Errorf("package without an import path")
		}
		result = append(result, value)
	}
}

func directCallers(packages []listedPackage, targets []string) map[string][]string {
	result := make(map[string][]string, len(targets))
	for _, target := range targets {
		result[target] = []string{}
		for _, pkg := range packages {
			if slices.Contains(pkg.Imports, "github.com/otuschhoff/adbind/"+target) {
				result[target] = append(result[target], pkg.ImportPath)
			}
		}
		slices.Sort(result[target])
	}
	return result
}

func TestLibraryInventoryParser(t *testing.T) {
	packages, err := readPackageStream([]byte("{\"ImportPath\":\"one\"}\n{\"ImportPath\":\"two\"}\n"))
	if err != nil || len(packages) != 2 || packages[1].ImportPath != "two" {
		t.Fatal("package stream did not preserve both objects", packages, err)
	}
	for _, body := range []string{"{", "{}"} {
		if _, err := readPackageStream([]byte(body)); err == nil {
			t.Fatal("invalid inventory accepted", body)
		}
		callers := directCallers([]listedPackage{
			{ImportPath: "one", Imports: []string{"github.com/otuschhoff/adbind/pkg/dcrouter"}},
			{ImportPath: "two", TestImports: []string{"github.com/otuschhoff/adbind/pkg/dcrouter"}},
			{ImportPath: "three", Imports: []string{"github.com/otuschhoff/adbind/pkg/domain/discovery"}},
		}, []string{"pkg/dcrouter", "pkg/domain"})
		if !slices.Equal(callers["pkg/dcrouter"], []string{"one"}) || len(callers["pkg/domain"]) != 0 {
			t.Fatal("caller mapping mixed test, prefix or unrelated imports", callers)
		}
	}
}

func TestLibrarySourceInventory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fixture.go")
	source := "package fixture\nvar hidden int\nconst Public = 5\ntype Options struct { Name string; secret int }\nfunc New(v Options) error { go func(){}(); return nil }\nfunc private(){}\nfunc init(){}\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := inspectSource(path, "fixture.go")
	if err != nil {
		t.Fatal(err)
	}
	api := strings.Join(result.API, "\n")
	if !result.Init || len(result.GoLines) != 1 || !slices.Equal(result.Globals, []string{"hidden"}) ||
		!strings.Contains(api, "Name string") || !strings.Contains(api, "func New(v Options) error") ||
		strings.Contains(api, "private") || strings.Contains(api, "secret") || strings.Contains(api, "go func") {
		t.Fatal("API/effect inventory lost its separation", result)
	}
}

func TestCaptureLibraryBaseline(t *testing.T) {
	path := os.Getenv("ADBIND_LIBRARY_BASELINE_OUTPUT")
	if path == "" {
		t.Skip("explicit source/API/Linux+Windows graph receipt; set absolute new output path and source commit")
	}
	source := os.Getenv("ADBIND_LIBRARY_BASELINE_SOURCE")
	commit, decodeErr := hex.DecodeString(source)
	if decodeErr != nil || len(commit) != 20 || !filepath.IsAbs(path) {
		t.Fatal("baseline requires exact source commit and absolute output path")
	}
	root := libraryRoot(t)
	head := exec.CommandContext(t.Context(), "git", "rev-parse", "HEAD")
	head.Dir = root
	current, headErr := head.Output()
	if headErr != nil || strings.TrimSpace(string(current)) != source {
		t.Fatal("baseline source does not identify HEAD", string(current), headErr)
	}
	status := exec.CommandContext(t.Context(), "git", "status", "--porcelain", "--untracked-files=all")
	status.Dir = root
	dirty, statusErr := status.Output()
	if statusErr != nil {
		t.Fatal(statusErr)
	}
	result := libraryInventory{
		SchemaVersion: 1, SourceCommit: source, WorktreeDirty: len(dirty) != 0, GoVersion: runtime.Version(),
	}
	for _, platform := range []string{"linux", "windows"} {
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		args := []string{"list", "-mod=readonly", "-deps", "-test", "-json"}
		for _, path := range baselinePackages {
			args = append(args, "./"+path)
		}
		command := exec.CommandContext(ctx, "go", args...)
		command.Dir = root
		command.Env = libraryEnvironment(map[string]string{
			"GOOS": platform, "GOARCH": "amd64", "CGO_ENABLED": "0",
			"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off",
		})
		var stderr bytes.Buffer
		command.Stderr = &stderr
		output, outputErr := command.Output()
		if outputErr != nil {
			cancel()
			t.Fatalf("%s dependency selection: %v\n%s", platform, outputErr, stderr.String())
		}
		packages, packageErr := readPackageStream(output)
		if packageErr != nil {
			cancel()
			t.Fatal(packageErr)
		}
		selection := platformContract{GOOS: platform, GOARCH: "amd64"}
		callers := exec.CommandContext(ctx, "go", "list", "-mod=readonly", "-json", "./pkg/...", "./cmd/...", "./internal/...")
		callers.Dir, callers.Env = root, command.Env
		stderr.Reset()
		callers.Stderr = &stderr
		body, callerErr := callers.Output()
		cancel()
		if callerErr != nil {
			t.Fatalf("%s maintained caller selection: %v\n%s", platform, callerErr, stderr.String())
		}
		maintained, maintainedErr := readPackageStream(body)
		if maintainedErr != nil {
			t.Fatal(maintainedErr)
		}
		selection.MaintainedPackages = len(maintained)
		selection.Callers = directCallers(maintained, baselinePackages)
		for _, pkg := range packages {
			pkg.Dir = ""
			pkg.Deps = nil
			selection.TestGraph = append(selection.TestGraph, pkg)
		}
		packagesByPath := make(map[string]listedPackage, len(packages))
		for _, pkg := range packages {
			packagesByPath[pkg.ImportPath] = pkg
		}
		for _, target := range baselinePackages {
			pkg, found := packagesByPath["github.com/otuschhoff/adbind/"+target]
			if !found {
				t.Fatal("missing selected production package", platform, target)
			}
			entry := packageContract{
				Path: target, Production: pkg.Imports, Closure: pkg.Deps,
				Tests: pkg.TestImports, ExternalTests: pkg.XTestImports,
			}
			files := append(slices.Clone(pkg.GoFiles), pkg.CgoFiles...)
			files = append(files, pkg.TestGoFiles...)
			files = append(files, pkg.XTestGoFiles...)
			slices.Sort(files)
			for _, name := range files {
				contract, err := inspectSource(filepath.Join(pkg.Dir, name), name)
				if err != nil {
					t.Fatal(err)
				}
				entry.Sources = append(entry.Sources, contract)
			}
			selection.Packages = append(selection.Packages, entry)
		}
		result.Platforms = append(result.Platforms, selection)
	}
	body, err := json.MarshalIndent(result, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	destination := openFixtureRoot(t, filepath.Dir(path))
	file, err := destination.OpenFile(filepath.Base(path), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	written, writeErr := file.Write(append(body, '\n'))
	if written != len(body)+1 {
		writeErr = errors.Join(writeErr, io.ErrShortWrite)
	}
	syncErr, closeErr := file.Sync(), file.Close()
	if err := errors.Join(writeErr, syncErr, closeErr); err != nil {
		t.Fatal("publish baseline", err)
	}
	t.Log("source/API/dependency baseline:", path)
}
