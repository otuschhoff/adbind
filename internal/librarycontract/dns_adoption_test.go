package librarycontract

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const dcrouterImportPath = "github.com/otuschhoff/adbind/pkg/dcrouter"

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
			command.Env = libraryEnvironment(map[string]string{
				"GOOS": platform, "CGO_ENABLED": "0",
				"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off",
			})
			body, commandErr := command.CombinedOutput()
			if commandErr != nil {
				t.Fatalf("exported DNS inventory: %v\n%s", commandErr, body)
			}
			packages, parseErr := readPackageStream(body)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			if len(packages) != 6 {
				t.Fatal("incomplete frozen DNS/discovery package inventory", len(packages))
			}
			surface := make(map[string][]string)
			siteRefreshDeclarations := 0
			for _, pkg := range packages {
				key := pkg.ImportPath
				if key == sdkModule+"/addns" {
					// Preserve D3 while separately checking the approved additions.
					key = sdkModule + "/dns/" + "ad"
				}
				for _, name := range pkg.GoFiles {
					source, sourceErr := inspectSource(filepath.Join(pkg.Dir, name), name)
					if sourceErr != nil {
						t.Fatal(sourceErr)
					}
					for _, declaration := range source.API {
						if pkg.ImportPath == "github.com/otuschhoff/adbind/pkg/dns" {
							// The inventory includes methods of the private cache adapter.
							// Normalize its codec rename without changing the public surface digest.
							switch declaration {
							case "func (store wireStore) GetCBOR(key string, value any) (bool, error)":
								declaration = strings.Replace(declaration, "GetCBOR", "GetJSON", 1)
							case "func (store wireStore) SetCBORBounded(key, prefix string, value any, expiry time.Time, entries, bytes int) error":
								declaration = strings.Replace(declaration, "SetCBORBounded", "SetJSONBounded", 1)
							}
						}
						if pkg.ImportPath == dcrouterImportPath {
							if declaration == "func (o *Owner) RefreshSitePreference(ctx context.Context, domain, site, matchedIP string, resolver DiscoveryResolver) error" {
								siteRefreshDeclarations++
								continue
							}
							declarations, declarationErr := historicalDCRouterDeclarations(declaration)
							if declarationErr != nil {
								t.Fatal(declarationErr)
							}
							surface[key] = append(surface[key], declarations...)
							continue
						}
						if pkg.ImportPath == sdkModule+"/dns" {
							if declaration == "func NormalizeHostname(s string) (string, error)" {
								continue
							}
							normalizedDeclaration, normalizationErr := historicalDNSDeclaration(declaration)
							if normalizationErr != nil {
								t.Fatal(normalizationErr)
							}
							declaration = normalizedDeclaration
						}
						if pkg.ImportPath == sdkModule+"/discovery" {
							if declaration == "func (event InventoryEvent) Clone() InventoryEvent" {
								continue
							}
							declaration = historicalDiscoveryDeclaration(declaration)
						}
						if pkg.ImportPath == sdkModule+"/addns" {
							normalizedDeclaration, omitDeclaration, adnsErr := historicalADNSDeclaration(declaration)
							if adnsErr != nil {
								t.Fatal(adnsErr)
							}
							declaration = normalizedDeclaration
							if omitDeclaration {
								continue
							}
						}
						surface[key] = append(surface[key], declaration)
					}
				}
				slices.Sort(surface[key])
			}
			if siteRefreshDeclarations != 1 {
				t.Fatalf("expected one approved context-aware site refresh declaration, got %d", siteRefreshDeclarations)
			}
			body, marshalErr := json.Marshal(surface)
			if marshalErr != nil {
				t.Fatal(marshalErr)
			}
			digest := sha256.Sum256(body)
			got := hex.EncodeToString(digest[:])
			// Includes the SDK's single-endpoint DNS exchange, answer TTL, and SummaryContext APIs.
			const want = "3d2f0d0a7c2d84e695b3c771621f8f8c04ee30272ed2cf58f9cb8ed133e57e55"
			if got != want {
				t.Fatalf("frozen DNS/discovery exported inventory: got %s, want %s", got, want)
			}
		})
	}
}

func historicalDiscoveryDeclaration(declaration string) string {
	const locate = "func (locator *Locator) Locate(ctx context.Context, request Request)"
	if declaration == locate+" (Result, error)" {
		return locate + " (result Result, err error)"
	}
	return declaration
}

func TestDNSHistoricalDiscoveryDeclaration(t *testing.T) {
	t.Parallel()

	const locate = "func (locator *Locator) Locate(ctx context.Context, request Request)"
	if got := historicalDiscoveryDeclaration(locate + " (Result, error)"); got != locate+" (result Result, err error)" {
		t.Fatalf("equivalent declaration was not normalized: %q", got)
	}
	for _, changed := range []string{locate + " (*Result, error)", locate + " (Result, bool)"} {
		if got := historicalDiscoveryDeclaration(changed); got != changed {
			t.Errorf("changed method type was normalized: %q -> %q", changed, got)
		}
	}
}

func historicalDCRouterDeclarations(declaration string) ([]string, error) {
	if !strings.HasPrefix(declaration, "type (") {
		return []string{declaration}, nil
	}
	set := token.NewFileSet()
	file, err := parser.ParseFile(set, "", "package dcrouter\n"+declaration, 0)
	if err != nil {
		return nil, err
	}
	if len(file.Decls) != 1 {
		return nil, fmt.Errorf("expected one dcrouter type group")
	}
	group, ok := file.Decls[0].(*ast.GenDecl)
	if !ok || group.Tok != token.TYPE {
		return nil, fmt.Errorf("expected a dcrouter type group")
	}
	// gofumpt grouped the facade's aliases in b3d4737. Split only groups of
	// aliases to qualified names, retaining each alias name and target.
	declarations := make([]string, 0, len(group.Specs))
	for _, spec := range group.Specs {
		alias, ok := spec.(*ast.TypeSpec)
		if !ok {
			return nil, fmt.Errorf("unexpected declaration in dcrouter type group")
		}
		target, qualified := alias.Type.(*ast.SelectorExpr)
		if !alias.Assign.IsValid() || alias.TypeParams != nil || !qualified {
			return []string{declaration}, nil
		}
		owner, ok := target.X.(*ast.Ident)
		if !ok {
			return []string{declaration}, nil
		}
		declarations = append(declarations, "type "+alias.Name.Name+" = "+owner.Name+"."+target.Sel.Name)
	}
	return declarations, nil
}

func TestDNSHistoricalDCRouterDeclarations(t *testing.T) {
	t.Parallel()

	const definedTypeGroup = "type (\n\tDC router.DC\n\tRouter = router.Router\n)"
	const constGroup = "const (\n\tFirst = iota\n\tSecond\n)"
	for _, tt := range []struct {
		name        string
		declaration string
		want        []string
	}{
		{
			name:        "grouped aliases match historical standalone aliases",
			declaration: "type (\n\tDC     = router.DC\n\tRouter = router.Router\n)",
			want:        []string{"type DC = router.DC", "type Router = router.Router"},
		},
		{
			name:        "new export and changed target remain visible",
			declaration: "type (\n\tDC = router.OtherDC\n\tExtra = other.Extra\n)",
			want:        []string{"type DC = router.OtherDC", "type Extra = other.Extra"},
		},
		{
			name:        "standalone alias stays unchanged",
			declaration: "type DC = router.DC",
			want:        []string{"type DC = router.DC"},
		},
		{
			name:        "defined type is not an alias",
			declaration: definedTypeGroup,
			want:        []string{definedTypeGroup},
		},
		{
			name:        "constant group stays unchanged",
			declaration: constGroup,
			want:        []string{constGroup},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := historicalDCRouterDeclarations(tt.declaration)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("normalized declarations = %q, want %q", got, tt.want)
			}
		})
	}
}

func historicalADNSDeclaration(declaration string) (string, bool, error) {
	declaration = historicalADNSResultNames(declaration)
	if declaration == "type BootstrapMethod string" ||
		declaration == "const (\n\tBootstrapExplicit BootstrapMethod = \"explicit\"\n\tBootstrapOS       BootstrapMethod = \"os\"\n)" ||
		declaration == "func ParseBootstrap(servers []string) ([]netip.AddrPort, error)" {
		return "", true, nil
	}
	if !strings.HasPrefix(declaration, "type Options struct {") {
		return declaration, false, nil
	}
	body, err := historicalOptionsDeclaration(declaration, "BootstrapMethods", "[]BootstrapMethod")
	return body, false, err
}

// Only exact declarations whose Go method types are unchanged match.
func historicalADNSResultNames(declaration string) string {
	const receiver = "func (client *Client) "
	for _, signature := range [...]struct {
		method string
		result string
	}{
		{method: "Query(ctx context.Context, name string, kind dnsmessage.Type)", result: "dns.Result"},
		{method: "LookupHost(ctx context.Context, name string)", result: "dns.HostResult"},
		{method: "LookupSRV(ctx context.Context, name string)", result: "dns.SRVResult"},
		{method: "Refresh(ctx context.Context)", result: "TopologyResult"},
	} {
		prefix := receiver + signature.method
		if declaration == prefix+" ("+signature.result+", error)" {
			return prefix + " (answer " + signature.result + ", resultErr error)"
		}
	}
	const diagnose = receiver + "Diagnose(ctx context.Context, lookupErr error)"
	if declaration == diagnose+" DiagnosticResult" {
		return diagnose + " (result DiagnosticResult)"
	}
	return declaration
}

func TestDNSHistoricalADDNSDeclarationsPreserveTypeChanges(t *testing.T) {
	t.Parallel()

	for _, changed := range []string{
		"func (client *Client) Diagnose(ctx context.Context, lookupErr error) *DiagnosticResult",
		"func (client *Client) Query(ctx context.Context, name string, kind dnsmessage.Type) (*dns.Result, error)",
		"func (client *Client) Refresh(ctx context.Context) (TopologyResult, bool)",
		"func ParseBootstrap(servers []string) ([]string, error)",
	} {
		got, excluded, err := historicalADNSDeclaration(changed)
		if err != nil || excluded || got != changed {
			t.Fatalf("changed method %q must remain visible: got %q, excluded %t, err %v", changed, got, excluded, err)
		}
	}
}

func historicalDNSDeclaration(declaration string) (string, error) {
	const receiver = "func (client *Client) "
	for _, signature := range [...]struct {
		method string
		result string
	}{
		{method: "Query(ctx context.Context, name string, kind dnsmessage.Type)", result: "Result"},
		{method: "LookupHost(ctx context.Context, name string)", result: "HostResult"},
		{method: "LookupSRV(ctx context.Context, name string)", result: "SRVResult"},
	} {
		prefix := receiver + signature.method
		if declaration == prefix+" ("+signature.result+", error)" {
			return prefix + " (result " + signature.result + ", err error)", nil
		}
	}
	if !strings.HasPrefix(declaration, "type Options struct {") {
		return declaration, nil
	}
	return historicalOptionsDeclaration(declaration, "Hooks", "observe.Hooks")
}

func TestDNSHistoricalDeclarationsPreserveTypeChanges(t *testing.T) {
	t.Parallel()

	for _, changed := range []string{
		"func (client *Client) Query(ctx context.Context, name string, kind dnsmessage.Type) (*Result, error)",
		"func (client *Client) LookupHost(ctx context.Context, name string) (HostResult, bool)",
		"func (client *Client) LookupSRV(ctx context.Context, name string) (HostResult, error)",
	} {
		got, err := historicalDNSDeclaration(changed)
		if err != nil || got != changed {
			t.Fatalf("changed method %q must remain visible: got %q, err %v", changed, got, err)
		}
	}
}

func historicalOptionsDeclaration(declaration, fieldName, fieldType string) (string, error) {
	set := token.NewFileSet()
	file, parseErr := parser.ParseFile(set, "", "package facade\n"+declaration, 0)
	if parseErr != nil {
		return "", parseErr
	}
	if len(file.Decls) != 1 {
		return "", fmt.Errorf("expected one options declaration, got %d", len(file.Decls))
	}
	decl, ok := file.Decls[0].(*ast.GenDecl)
	if !ok || decl.Tok != token.TYPE || len(decl.Specs) != 1 {
		return "", errors.New("expected one options type specification")
	}
	spec, ok := decl.Specs[0].(*ast.TypeSpec)
	if !ok {
		return "", errors.New("expected options type specification")
	}
	structure, ok := spec.Type.(*ast.StructType)
	if !ok {
		return "", errors.New("expected options struct")
	}
	fields := structure.Fields
	retained := make([]*ast.Field, 0, len(fields.List))
	found := false
	for _, field := range fields.List {
		matches := slices.ContainsFunc(field.Names, func(name *ast.Ident) bool { return name.Name == fieldName })
		if !matches {
			retained = append(retained, field)
			continue
		}
		if found || len(field.Names) != 1 {
			return "", fmt.Errorf("approved %s field must occur exactly once and be ungrouped", fieldName)
		}
		var actualType bytes.Buffer
		if nodeErr := format.Node(&actualType, set, field.Type); nodeErr != nil {
			return "", nodeErr
		}
		if actualType.String() != fieldType {
			return "", fmt.Errorf("unexpected approved %s field type: %s", fieldName, actualType.String())
		}
		found = true
	}
	if !found {
		return "", fmt.Errorf("approved %s field absent", fieldName)
	}
	fields.List = retained
	var output bytes.Buffer
	if nodeErr := format.Node(&output, set, file.Decls[0]); nodeErr != nil {
		return "", nodeErr
	}
	body, sourceErr := format.Source([]byte("package facade\n" + strings.ReplaceAll(output.String(), "\n\n", "\n")))
	if sourceErr != nil {
		return "", sourceErr
	}
	return strings.TrimSpace(strings.TrimPrefix(string(body), "package facade")), nil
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
			switch node := node.(type) {
			case *ast.GoStmt:
				ownWorkers = true
			case *ast.CallExpr:
				found = found || callsDNSDelegate(node, delegate)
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

func callsDNSDelegate(call *ast.CallExpr, delegate string) bool {
	switch name := call.Fun.(type) {
	case *ast.Ident:
		return name.Name == delegate
	case *ast.SelectorExpr:
		if owner, ok := name.X.(*ast.Ident); ok {
			return owner.Name+"."+name.Sel.Name == delegate
		}
	}
	return false
}

func TestDNSSharedMechanicsDelegation(t *testing.T) {
	root := libraryRoot(t)
	tree := openFixtureRoot(t, root)
	for _, check := range []struct{ file, function, delegate string }{
		{"pkg/dns/resolver.go", "LookupHost", "r.lookupWireHost"},
		{"pkg/dns/resolver.go", "LookupSRV", "r.lookupWireSRV"},
		{"pkg/dns/resolver.go", "LookupAddr", "r.lookupWireAddr"},
		{"pkg/dns/wire.go", "exchangeWire", "core.Exchange"},
		{"ad/dns/client.go", "query", "client.raceQuestion"},
		{"ad/dns/client.go", "raceQuestion", "dnswire.Race"},
		{"ad/dns/lookup.go", "answerData", "dnswire.Answers"},
		{"ad/internal/dnsclient/wire.go", "lookupWireTiers", "dnswire.Race"},
		{"ad/internal/dnsclient/wire.go", "Exchange", "exchange"},
		{"ad/internal/dnsclient/wire.go", "exchange", "dnswire.WalkAliases"},
		{"ad/dns/exchange.go", "Exchange", "dnswire.WalkAliases"},
		{"ad/dns/exchange.go", "Exchange", "dnswire.Exchange"},
		{"ad/internal/dnswire/aliases.go", "readResponse", "Answers"},
		{"ad/internal/dnsclient/wire.go", "exchange", "dnswire.ExchangeWithPeer"},
		{"ad/internal/dnsclient/wire.go", "exchangeOnce", "dnswire.Exchange"},
	} {
		body, err := tree.ReadFile(check.file)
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
		body     string
		delegate string
		ok       bool
	}{
		{"package p; func query() { dnswire.Race() }", "dnswire.Race", true},
		{"package p; func query() { other.Race() }", "dnswire.Race", false},
		{"package p; func query() { go attempt(); dnswire.Race() }", "dnswire.Race", false},
		{"package p; func other() { dnswire.Race() }", "dnswire.Race", false},
		{"package p; func query(", "dnswire.Race", false},
		{"package p; func query() { exchange() }", "exchange", true},
		{"package p; func query() { other() }", "exchange", false},
		{"package p; func query() { go attempt(); exchange() }", "exchange", false},
		{"package p; func query() {}; func exchange() { dnswire.Answers() }", "dnswire.Answers", false},
		{"package p; func query() { go attempt(); dnswire.Answers(); dnswire.ExchangeWithPeer() }", "dnswire.Answers", false},
		{"package p; func query() { other.ExchangeWithPeer() }", "dnswire.ExchangeWithPeer", false},
	} {
		err := dnsDelegationError([]byte(check.body), "query", check.delegate)
		if (err == nil) != check.ok {
			t.Fatal("DNS delegation control", check.body, err)
		}
	}
}

func TestDNSHistoricalOptionsRejectionControls(t *testing.T) {
	for _, check := range []struct {
		name, declaration, field, fieldType, want string
	}{
		{"hooks", "type Options struct { Servers []string; Hooks observe.Hooks }", "Hooks", "observe.Hooks", "type Options struct{ Servers []string }"},
		{"bootstrap", "type Options struct { Domain string; BootstrapMethods []BootstrapMethod }", "BootstrapMethods", "[]BootstrapMethod", "type Options struct{ Domain string }"},
		{"missing", "type Options struct { Servers []string }", "Hooks", "observe.Hooks", ""},
		{"foreign-type", "type Options struct { Hooks other.Hooks }", "Hooks", "observe.Hooks", ""},
		{"pointer", "type Options struct { Hooks *observe.Hooks }", "Hooks", "observe.Hooks", ""},
		{"grouped", "type Options struct { Hooks, Other observe.Hooks }", "Hooks", "observe.Hooks", ""},
		{"duplicate", "type Options struct { Hooks observe.Hooks; Hooks observe.Hooks }", "Hooks", "observe.Hooks", ""},
		{"bootstrap-fixed-array", "type Options struct { BootstrapMethods [2]BootstrapMethod }", "BootstrapMethods", "[]BootstrapMethod", ""},
		{"bootstrap-foreign-element", "type Options struct { BootstrapMethods []OtherMethod }", "BootstrapMethods", "[]BootstrapMethod", ""},
		{"malformed", "type Options struct {", "Hooks", "observe.Hooks", ""},
	} {
		t.Run(check.name, func(t *testing.T) {
			got, err := historicalOptionsDeclaration(check.declaration, check.field, check.fieldType)
			if check.want == "" {
				if err == nil {
					t.Fatal("unexpected acceptance of unapproved options")
				}
			} else if err != nil || got != check.want {
				t.Fatalf("historical options = %q, %v; want %q", got, err, check.want)
			}
		})
	}
	const other = "type Event struct { Hooks string }"
	if got, err := historicalDNSDeclaration(other); err != nil || got != other {
		t.Fatalf("unrelated declaration changed: %q, %v", got, err)
	}
}
