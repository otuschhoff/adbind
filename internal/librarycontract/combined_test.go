package librarycontract

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func checkCombinedHostCalls(t *testing.T, pkg listedPackage) {
	t.Helper()
	if !within(pkg.ImportPath, sdkModule) {
		return
	}
	banned := map[string]map[string]bool{
		"net":      {"Listen": true, "ListenPacket": true, "ListenTCP": true, "ListenUDP": true, "ListenUnix": true, "ListenUnixgram": true},
		"net/http": {"ListenAndServe": true, "ListenAndServeTLS": true},
		"os":       {"Create": true, "WriteFile": true, "Mkdir": true, "MkdirAll": true, "Remove": true, "RemoveAll": true, "Rename": true, "Chmod": true, "Chown": true, "Setenv": true, "Unsetenv": true, "Clearenv": true},
	}
	for _, name := range pkg.GoFiles {
		tree, err := parser.ParseFile(token.NewFileSet(), filepath.Join(pkg.Dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		imports := make(map[string]string)
		for _, spec := range tree.Imports {
			path, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				t.Fatal(err)
			}
			alias := filepath.Base(path)
			if spec.Name != nil {
				alias = spec.Name.Name
			}
			imports[alias] = path
		}
		for _, declaration := range tree.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && function.Name.Name == "init" {
				t.Fatal("combined SDK closure has hidden initialization", pkg.ImportPath, name)
			}
		}
		ast.Inspect(tree, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			selector, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			library, ok := selector.X.(*ast.Ident)
			if ok && banned[imports[library.Name]][selector.Sel.Name] {
				t.Error("combined SDK closure mutates host or creates listener", pkg.ImportPath, name, library.Name, selector.Sel.Name)
			}
			return true
		})
	}
}

func combinedDNS(t *testing.T, resolver combinedResolver) string {
	t.Helper()
	return combinedDNSState(t, func() combinedResolver { return resolver })
}

func combinedDNSState(t *testing.T, current func() combinedResolver) string {
	t.Helper()
	return combinedDNSReplies(t, current, false)
}

func combinedDNSReplies(t *testing.T, current func() combinedResolver, partial bool) string {
	t.Helper()
	return combinedDNSRepliesWithRecursion(t, current, partial, true)
}

func combinedDNSRepliesWithRecursion(t *testing.T, current func() combinedResolver, partial, recursion bool) string {
	t.Helper()
	return combinedDNSRepliesWithPolicy(t, current, partial, recursion, nil)
}

func combinedDNSRepliesWithPolicy(t *testing.T, current func() combinedResolver, partial, recursion bool, answer func(dnsmessage.Question, *dnsmessage.Message) bool) string {
	t.Helper()
	packet, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	workers.Go(func() {
		body := make([]byte, 65535)
		for {
			count, remote, err := packet.ReadFrom(body)
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			var request dnsmessage.Message
			if unpackErr := request.Unpack(body[:count]); unpackErr != nil {
				t.Error(unpackErr)
				return
			}
			resolver := current()
			response := dnsmessage.Message{Header: dnsmessage.Header{ID: request.ID, Response: true, Authoritative: true, RecursionAvailable: recursion}, Questions: request.Questions}
			for _, question := range request.Questions {
				header := dnsmessage.ResourceHeader{Name: question.Name, Type: question.Type, Class: dnsmessage.ClassINET, TTL: 30}
				name := question.Name.String()
				if answer != nil && answer(question, &response) {
					continue
				}
				switch question.Type {
				case dnsmessage.TypeSRV:
					if !strings.HasSuffix(name, ".example.test.") {
						t.Error("discovery escaped configured domain", name)
						return
					}
					port := resolver.ldapPort
					if strings.HasPrefix(name, "_kerberos.") {
						port = resolver.kdcPort
					}
					response.Answers = append(response.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.SRVResource{Port: port, Target: dnsmessage.MustNewName(resolver.hostname() + ".")}})
				case dnsmessage.TypeA:
					switch {
					case strings.HasSuffix(name, ".external.test."):
						if !recursion {
							t.Error("namespace-only composition issued external probe", name)
							return
						}
						response.Authoritative = false
						response.RecursionAvailable = true
					case partial && name == "unavailable.example.test.":
						response.Answers = append(response.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}}})
						continue
					case name != resolver.hostname()+".":
						t.Error("unexpected host lookup", name)
						return
					}
					response.Answers = append(response.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}})
				case dnsmessage.TypeAAAA:
					response.Authorities = append(response.Authorities, dnsmessage.Resource{
						Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 30},
						Body:   &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("dc.example.test."), MBox: dnsmessage.MustNewName("hostmaster.example.test."), MinTTL: 30},
					})
				case dnsmessage.TypeNS:
					response.Answers = append(response.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName(resolver.hostname() + ".")}})
					if partial {
						response.Answers = append(response.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName("unavailable.example.test.")}})
					}
				case dnsmessage.TypeSOA:
					response.Answers = append(response.Answers, dnsmessage.Resource{Header: header, Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("dc.example.test."), MBox: dnsmessage.MustNewName("hostmaster.example.test."), MinTTL: 30}})
				case dnsmessage.TypeCNAME, dnsmessage.TypePTR, dnsmessage.TypeMX, dnsmessage.TypeTXT,
					dnsmessage.TypeOPT, dnsmessage.TypeSVCB, dnsmessage.TypeHTTPS, dnsmessage.TypeWKS,
					dnsmessage.TypeHINFO, dnsmessage.TypeMINFO, dnsmessage.TypeAXFR, dnsmessage.TypeALL:
					fallthrough
				default:
					t.Error("unexpected DNS type", question.Type)
					return
				}
			}
			reply, err := response.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := packet.WriteTo(reply, remote); err != nil {
				t.Error(err)
				return
			}
		}
	})
	t.Cleanup(func() {
		if err := packet.Close(); err != nil {
			t.Error(err)
		}
		workers.Wait()
	})
	return packet.LocalAddr().String()
}

func TestSDKIndependentCombinedConsumerAndRecipientExample(t *testing.T) {
	t.Parallel()
	root, directory := libraryRoot(t), t.TempDir()
	sdk, consumer := filepath.Join(directory, "sdk"), filepath.Join(directory, "consumer")
	if err := os.CopyFS(sdk, os.DirFS(filepath.Join(root, "ad"))); err != nil {
		t.Fatal(err)
	}
	if err := os.CopyFS(consumer, os.DirFS(filepath.Join(root, "integration", "library-consumers", "combined"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	run := func(platform string, command *exec.Cmd) []byte {
		t.Helper()
		command.Dir = consumer
		command.Env = libraryEnvironment(map[string]string{"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off", "GOOS": platform, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0"})
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("combined %s %v: %v\n%s", platform, command.Args, err, output)
		}
		return output
	}
	run("linux", exec.CommandContext(ctx, "go", "mod", "edit", "-replace="+sdkModule+"=../sdk"))
	run("linux", exec.CommandContext(ctx, "go", "mod", "tidy"))
	for _, platform := range []string{"linux", "windows"} {
		list := exec.CommandContext(ctx, "go", "list", "-mod=readonly", "-deps", "-test", "-json", "./...")
		packages, err := readPackageStream(run(platform, list))
		if err != nil {
			t.Fatal(err)
		}
		var found bool
		for _, pkg := range packages {
			checkCombinedHostCalls(t, pkg)
			found = found || pkg.ImportPath == sdkModule+"/adclient"
			if pkg.Module != nil && forbiddenModule(pkg.Module.Path) {
				t.Fatal("combined consumer imported application module", pkg.Module)
			}
			for _, prefix := range []string{sdkModule + "/discovery/netlogon", "github.com/otuschhoff/adbind/pkg", "github.com/otuschhoff/adbind/internal"} {
				if within(pkg.ImportPath, prefix) {
					t.Fatal("combined consumer pulled unrelated schema/daemon adapter", pkg.ImportPath)
				}
			}
			if pkg.Module != nil && pkg.Module.Path == "github.com/otuschhoff/ldap/v3" && (pkg.Module.Replace != nil || pkg.Module.Version != canonicalLDAPVersion) {
				t.Fatal("copied LDAP replacement/version required")
			}
		}
		if !found {
			t.Fatal("consumer did not import combined facade")
		}
	}
	native := filepath.Join(directory, "combined.exe")
	const admail = sdkModule + "/examples/admail"
	run(runtime.GOOS, exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", "../combined.exe", "."))
	run(runtime.GOOS, exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", "../admail.exe", admail))
	run(runtime.GOOS, exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-cover", "-coverpkg="+admail, "-o", "../admail-covered.exe", admail))
	run("windows", exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", "../combined-windows.exe", "."))
	run("windows", exec.CommandContext(ctx, "go", "build", "-trimpath", "-mod=readonly", "-o", "../admail-windows.exe", admail))
	options, machine := combinedFixture(t)
	resolver, ok := options.Discovery.Resolver.(combinedResolver)
	if !ok {
		t.Fatal("unexpected combined fixture resolver")
	}
	dns := combinedDNS(t, resolver)
	ca := filepath.Join(directory, "ca.pem")
	if err := os.WriteFile(ca, machine.CAPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	keyRoot := openFixtureRoot(t, filepath.Dir(options.Keytab))
	keyName := filepath.Base(options.Keytab)
	original, readErr := keyRoot.ReadFile(keyName)
	if readErr != nil {
		t.Fatal(readErr)
	}
	keyDigest, caDigest := sha256.Sum256(original), sha256.Sum256(machine.CAPEM)
	clear(original)
	readonly := filepath.Join(directory, "readonly")
	if mkdirErr := os.Mkdir(readonly, 0o500); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	execute := func(command *exec.Cmd, coverDir string) ([]byte, []byte, error) {
		command.Dir = readonly
		command.Env = libraryEnvironment(map[string]string{"HOME": readonly, "TMPDIR": readonly, "LOCALAPPDATA": readonly, "KRB5_CONFIG": filepath.Join(readonly, "must-not-read"), "KRB5_KTNAME": filepath.Join(readonly, "wrong-keytab"), "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1", "GOWORK": "off", "GOCOVERDIR": coverDir})
		var output, diagnostic bytes.Buffer
		command.Stdout, command.Stderr = &output, &diagnostic
		commandErr := command.Run()
		return output.Bytes(), diagnostic.Bytes(), commandErr
	}
	consumerCommand := exec.CommandContext(ctx, "../combined.exe")
	consumerCommand.Args = append(consumerCommand.Args, options.Keytab, ca, dns)
	output, diagnostic, runErr := execute(consumerCommand, "")
	if runErr != nil || strings.TrimSpace(string(output)) != "independent combined AD consumer passed" || len(diagnostic) != 0 {
		t.Fatalf("combined read-only runtime: %v\n%s\n%s", runErr, output, diagnostic)
	}
	qualifyCombinedReplacementRuntime(t, native, options, machine)
	arguments := []string{"-domain", "example.test", "-dns", dns, "-realm", options.Realm, "-principal", options.Principal, "-keytab", options.Keytab, "-ca", ca}
	scenarios := []struct {
		name string
		code int
		text string
	}{
		{"alice", 0, "alice@example.test"}, {"primary", 0, "Primary@example.test"}, {"missing", 3, "recipient not found"}, {"duplicate", 4, "recipient ambiguous"}, {"missingmail", 5, "mail attribute missing"}, {"multimail", 6, "mail attribute ambiguous"}, {"multiprimary", 6, "mail attribute ambiguous"}, {"badproxy", 7, "mailbox rejected"}, {"injection", 7, "mailbox rejected"}, {"display", 7, "mailbox rejected"}, {"outage", 75, "directory or mailbox failure"},
	}
	coverageDirectory := t.TempDir()
	for _, withCoverage := range []bool{false, true} {
		coverDir := ""
		if withCoverage {
			coverDir = coverageDirectory
		}
		for _, scenario := range scenarios {
			command := exec.CommandContext(ctx, "../admail.exe")
			if withCoverage {
				command = exec.CommandContext(ctx, "../admail-covered.exe")
			}
			command.Args = append(command.Args, arguments...)
			command.Args = append(command.Args, scenario.name)
			output, diagnostic, scenarioErr := execute(command, coverDir)
			code := 0
			if scenarioErr != nil {
				var exit *exec.ExitError
				if !errors.As(scenarioErr, &exit) {
					t.Fatal(scenarioErr)
				}
				code = exit.ExitCode()
			}
			if code != scenario.code || scenario.code == 0 && string(output) != scenario.text+"\n" || scenario.code != 0 && !strings.Contains(string(diagnostic), scenario.text) {
				t.Fatalf("example %s: code=%d error=%v output=%s diagnostic=%s", scenario.name, code, scenarioErr, output, diagnostic)
			}
			if scenario.code != 0 && (len(output) != 0 || strings.Contains(string(diagnostic), "alice@example.test")) || scenario.code == 0 && len(diagnostic) != 0 {
				t.Fatal("recipient output/diagnostic separation failed", scenario.name)
			}
		}
	}
	profile := filepath.Join(directory, "admail.out")
	if output := os.Getenv("ADBIND_LIBRARY_EXAMPLE_COVERAGE_DIR"); output != "" {
		file, createErr := os.CreateTemp(output, "admail-*.out")
		if createErr != nil {
			t.Fatal(createErr)
		}
		profile = file.Name()
		if closeErr := file.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}
	coverage := exec.CommandContext(ctx, "go", "tool", "covdata", "textfmt")
	coverage.Args = append(coverage.Args, "-i="+coverageDirectory, "-o="+profile)
	run(runtime.GOOS, coverage)
	entries, err := os.ReadDir(readonly)
	if err != nil || len(entries) != 0 {
		t.Fatal("combined consumer changed read-only workdir", entries, err)
	}
	for _, file := range []struct {
		root   *os.Root
		name   string
		digest [32]byte
	}{
		{root: keyRoot, name: keyName, digest: keyDigest},
		{root: openFixtureRoot(t, directory), name: "ca.pem", digest: caDigest},
	} {
		body, err := file.root.ReadFile(file.name)
		if err != nil || sha256.Sum256(body) != file.digest {
			t.Fatal("consumer changed provisioned credentials/trust", filepath.Join(file.root.Name(), file.name), err)
		}
		clear(body)
	}
}
