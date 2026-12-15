package librarycontract

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func archiveConsumer(t *testing.T, proxy archiveProxy, leaf string) string {
	t.Helper()
	directory := archiveConsumerSource(t, proxy.root, leaf)
	archiveCommand(t, directory, proxy.environment(runtime.GOOS), "mod", "tidy")
	return directory
}

func archiveConsumerSource(t *testing.T, root, leaf string) string {
	t.Helper()
	directory := t.TempDir()
	module, version := sdkModule, candidateSDKVersion
	if leaf == "application" {
		module, version = appModule, candidateAppVersion
		writeArchiveFile(t, filepath.Join(directory, "main.go"), []byte(
			"package main\nimport \"github.com/otuschhoff/adbind/pkg/domain\"\n"+
				"var _ = (*domain.Domain).VerifyMachineCredentials\nfunc main() {}\n"))
	} else {
		copyArchiveConsumerSource(t, root, leaf, directory)
	}
	writeArchiveFile(t, filepath.Join(directory, "go.mod"), []byte(
		"module example.test/archive-"+leaf+"\n\ngo 1.26.0\n\nrequire "+module+" "+version+"\n"))
	return directory
}

func copyArchiveConsumerSource(t *testing.T, root, leaf, directory string) {
	t.Helper()
	if err := os.CopyFS(directory, os.DirFS(filepath.Join(root, "integration", "library-consumers", leaf))); err != nil {
		t.Fatal(err)
	}
	destination := openFixtureRoot(t, directory)
	// No inherited sums or source replacements.
	if err := destination.Remove("go.mod"); err != nil {
		t.Fatal(err)
	}
	if err := destination.Remove("go.sum"); err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func checkArchiveModules(t *testing.T, proxy archiveProxy, directory string, application bool) {
	t.Helper()
	output := archiveCommand(t, directory, proxy.environment(runtime.GOOS), "list", "-mod=readonly", "-m", "-json", "all")
	decoder := json.NewDecoder(bytes.NewReader(output))
	foundSDK, foundApp := false, false
	for decoder.More() {
		var module listedModule
		if err := decoder.Decode(&module); err != nil {
			t.Fatal(err)
		}
		if module.Replace != nil || (!application && module.Path == appModule) {
			t.Fatal("archive consumer inherited forbidden module/replacement", module)
		}
		if module.Path == "github.com/otuschhoff/ldap/v3" && module.Version != canonicalLDAPVersion ||
			within(module.Path, "github.com/go-ldap/ldap") {
			t.Fatal("archive consumer changed the canonical LDAP provenance", module)
		}
		foundSDK = foundSDK || module.Path == sdkModule && module.Version == candidateSDKVersion
		foundApp = foundApp || module.Path == appModule && module.Version == candidateAppVersion
	}
	if !foundSDK || application && !foundApp {
		t.Fatal("ordinary require did not select the actual candidate archives", foundSDK, foundApp)
	}
	archiveCommand(t, directory, proxy.environment(runtime.GOOS), "mod", "verify")
	archiveCommand(t, directory, proxy.environment(runtime.GOOS), "mod", "tidy", "-diff")
}

func TestSDKRootDSEArchiveConsumer(t *testing.T) {
	testDirectoryArchiveConsumer(t, "rootdse")
}

func TestSDKMachineAccountArchiveConsumer(t *testing.T) {
	testDirectoryArchiveConsumer(t, "machine")
}

func testDirectoryArchiveConsumer(t *testing.T, feature string) {
	t.Helper()
	if os.Getenv("ADBIND_LIBRARY_ARCHIVES") != "1" {
		t.Skip("explicit offline archive gate; prepare upstream module archives first")
	}
	proxy := prepareArchiveProxy(t)
	proxy.cache = filepath.Join(t.TempDir(), "empty-module-cache")
	consumer := t.TempDir()
	filename := feature + "_test.go"
	fixtures, err := openFixtureRoot(t, proxy.root).ReadFile(filepath.Join("ad", "directory", filename))
	if err != nil {
		t.Fatal(err)
	}
	writeArchiveFile(t, filepath.Join(consumer, filename), fixtures)
	writeArchiveFile(t, filepath.Join(consumer, "go.mod"), []byte(
		"module example.test/"+feature+"-consumer\n\ngo 1.26.0\n\nrequire "+sdkModule+" "+candidateSDKVersion+"\n"))
	env := proxy.environment(runtime.GOOS)
	archiveCommand(t, consumer, env, "mod", "tidy")
	checkArchiveModules(t, proxy, consumer, false)
	archiveCommand(t, consumer, env, "test", "-mod=readonly", "-count=1", ".")
}

func TestSDKReplacementFreeCandidateArchives(t *testing.T) {
	if os.Getenv("ADBIND_LIBRARY_ARCHIVES") != "1" {
		t.Skip("explicit L7 offline archive gate; prepare upstream module archives first")
	}
	if err := dnsQualificationOutputError(os.Getenv("ADBIND_DNS_QUALIFICATION_OUTPUT")); err != nil {
		t.Fatal(err)
	}
	proxy := prepareArchiveProxy(t)
	var dnsReports []dnsQualificationReport
	for _, leaf := range []string{"discovery", "kerberos", "ldap", "combined", "dns", "ad-dns"} {
		t.Run(leaf, func(t *testing.T) {
			// Each consumer starts with an empty cache, not another leaf's
			// downloaded candidate or the checkout's extracted module sources.
			consumerProxy := proxy
			consumerProxy.cache = filepath.Join(t.TempDir(), "empty-module-cache")
			directory := archiveConsumer(t, consumerProxy, leaf)
			checkArchiveModules(t, consumerProxy, directory, false)
			for _, platform := range []string{"linux", "windows"} {
				packages, err := readPackageStream(archiveCommand(t, directory, consumerProxy.environment(platform),
					"list", "-mod=readonly", "-deps", "-test", "-json", "./..."))
				if err != nil {
					t.Fatal(err)
				}

				found := false
				owner := map[string]string{
					"discovery": "discovery", "kerberos": "kerberos", "ldap": "directory",
					"combined": "adclient", "dns": "dns", "ad-dns": "addns",
				}[leaf]
				for _, pkg := range packages {
					found = found || pkg.ImportPath == sdkModule+"/"+owner
					if pkg.Module != nil && (pkg.Module.Replace != nil || forbiddenModule(pkg.Module.Path)) {
						t.Fatal("archive graph contains forbidden module", pkg.Module)
					}
					if err := sdkDependencyError(sdkModule+"/"+owner, pkg.ImportPath, false); err != nil {
						t.Fatal(platform, err)
					}
					checkCombinedHostCalls(t, pkg)
					if pkg.Module != nil && pkg.Module.Path == sdkModule && !strings.HasPrefix(pkg.Dir, consumerProxy.cache+string(filepath.Separator)) {
						t.Fatal("SDK code did not come from the fresh archive cache", pkg.Dir)
					}
				}
				if !found {
					t.Fatal("archive consumer lacks its required leaf")
				}
				archiveCommand(t, directory, consumerProxy.environment(platform), "build", "-mod=readonly",
					"-o", filepath.Join(directory, "consumer-"+platform+".exe"), ".")
				t.Logf("%s/%s replacement-free compiled closure: %d package nodes", leaf, platform, len(packages))
			}
			switch leaf {
			case "dns", "ad-dns":
				reports := archiveDNSRuntime(t, directory, leaf)
				if leaf == "ad-dns" {
					dnsReports = reports
				}
			case "combined":
				archiveCombinedRuntime(t, consumerProxy, directory)
			case "discovery":
				work := filepath.Join(directory, "runtime")
				if err := openFixtureRoot(t, directory).Mkdir("runtime", 0o777); err != nil {
					t.Fatal(err)
				}
				const nativePath = "../consumer-" + runtime.GOOS + ".exe"
				command := exec.CommandContext(t.Context(), nativePath)
				command.Dir = work
				output, err := command.CombinedOutput()
				if err != nil || strings.TrimSpace(string(output)) != "independent discovery consumer passed" {
					t.Fatal("archived discovery runtime", err, string(output))
				}
			}
		})
	}
	t.Run("sdk-source-module", func(t *testing.T) {
		proxy := proxy
		proxy.cache = filepath.Join(t.TempDir(), "empty-module-cache")
		directory := t.TempDir()
		writeArchiveFile(t, filepath.Join(directory, "go.mod"), []byte(
			"module example.test/archive-sdk-tests\n\ngo 1.26.0\n\nrequire "+sdkModule+" "+candidateSDKVersion+"\n"))
		var downloaded struct{ Dir string }
		if err := json.Unmarshal(archiveCommand(t, directory, proxy.environment(runtime.GOOS),
			"mod", "download", "-json", sdkModule+"@"+candidateSDKVersion), &downloaded); err != nil || downloaded.Dir == "" {
			t.Fatal("SDK archive extraction failed", err)
		}
		source := filepath.Join(t.TempDir(), "sdk")
		if err := os.CopyFS(source, os.DirFS(downloaded.Dir)); err != nil {
			t.Fatal(err)
		}
		archiveCommand(t, source, proxy.environment(runtime.GOOS), "mod", "tidy", "-diff")
		archiveCommand(t, source, proxy.environment(runtime.GOOS), "test", "-short", "-count=1", "-timeout=120s", "./...")
		for _, platform := range []string{"linux", "windows"} {
			packages, err := readPackageStream(archiveCommand(t, source, proxy.environment(platform), "list", "-deps", "-test", "-json", "./..."))
			if err != nil {
				t.Fatal(err)
			}
			for _, pkg := range packages {
				if pkg.Module != nil && (pkg.Module.Replace != nil || forbiddenModule(pkg.Module.Path)) {
					t.Fatal("SDK archive/test graph imports application dependency", platform, pkg.ImportPath)
				}
				if within(pkg.ImportPath, sdkModule) {
					for _, dependency := range pkg.Deps {
						if err := sdkDependencyError(pkg.ImportPath, dependency, pkg.ForTest != "" || strings.HasSuffix(pkg.ImportPath, ".test")); err != nil {
							t.Fatal(platform, err)
						}
					}
				}
			}
			archiveCommand(t, source, proxy.environment(platform), "build", "./...")
		}
	})
	t.Run("application", func(t *testing.T) {
		proxy := proxy
		proxy.cache = filepath.Join(t.TempDir(), "empty-module-cache")
		directory := archiveConsumerSource(t, proxy.root, "application")
		archiveCommand(t, directory, proxy.environment(runtime.GOOS), "mod", "tidy")
		checkArchiveModules(t, proxy, directory, true)
		for _, platform := range []string{"linux", "windows"} {
			archiveCommand(t, directory, proxy.environment(platform), "build", "-mod=readonly", "-o", filepath.Join(directory, platform+".exe"), ".")
			archiveCommand(t, directory, proxy.environment(platform), "build", "-mod=mod", "-o", filepath.Join(directory, "adbind-"+platform+".exe"), appModule+"/cmd/adbind")
			archiveCommand(t, directory, proxy.environment(platform), "build", "-mod=readonly", "-o", filepath.Join(directory, "adbind-"+platform+".exe"), appModule+"/cmd/adbind")
		}
		var downloaded struct{ Dir string }
		if err := json.Unmarshal(archiveCommand(t, directory, proxy.environment(runtime.GOOS),
			"mod", "download", "-json", appModule+"@"+candidateAppVersion), &downloaded); err != nil || downloaded.Dir == "" {
			t.Fatal("application archive extraction failed", err)
		}
		source := filepath.Join(t.TempDir(), "application")
		if err := os.CopyFS(source, os.DirFS(downloaded.Dir)); err != nil {
			t.Fatal(err)
		}
		archiveCommand(t, source, proxy.environment(runtime.GOOS), "mod", "tidy", "-diff")
	})
	t.Run("private-internal-rejected", func(t *testing.T) {
		directory := t.TempDir()
		writeArchiveFile(t, filepath.Join(directory, "go.mod"), []byte(
			"module example.test/archive-negative\n\ngo 1.26.0\n\nrequire "+sdkModule+" "+candidateSDKVersion+"\n"))
		writeArchiveFile(t, filepath.Join(directory, "main.go"), []byte(
			"package main\nimport _ \"github.com/otuschhoff/adbind/ad/internal/flight\"\nfunc main() {}\n"))
		command := exec.CommandContext(t.Context(), "go", "build", "-mod=mod", ".")
		command.Dir, command.Env = directory, libraryEnvironment(proxy.environment(runtime.GOOS))
		output, err := command.CombinedOutput()
		var failure *exec.ExitError
		if !errors.As(err, &failure) || !strings.Contains(string(output), "use of internal package") {
			t.Fatal("expected internal visibility rejection, not setup failure", err, string(output))
		}
	})
	t.Run("cache-integrity-rejected", func(t *testing.T) {
		fresh := proxy
		fresh.cache = filepath.Join(t.TempDir(), "empty-cache")
		directory := archiveConsumer(t, fresh, "discovery")
		cache := openFixtureRoot(t, fresh.cache)
		path := filepath.Join(filepath.FromSlash(sdkModule)+"@"+candidateSDKVersion, "discovery", "locator.go")
		if err := cache.Chmod(path, 0o600); err != nil {
			t.Fatal(err)
		}
		file, err := cache.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := file.WriteString("\n// deliberate local integrity-control mutation\n")
		if writeCloseErr := errors.Join(writeErr, file.Close()); writeCloseErr != nil {
			t.Fatal(writeCloseErr)
		}
		command := exec.CommandContext(t.Context(), "go", "mod", "verify")
		command.Dir, command.Env = directory, libraryEnvironment(fresh.environment(runtime.GOOS))
		output, err := command.CombinedOutput()
		var failure *exec.ExitError
		if !errors.As(err, &failure) || !strings.Contains(string(output), sdkModule) || !strings.Contains(string(output), "has been modified") {
			t.Fatal("tampered archive extraction was not rejected", err, string(output))
		}
	})
	t.Run("missing-candidate-rejected", func(t *testing.T) {
		directory := t.TempDir()
		writeArchiveFile(t, filepath.Join(directory, "go.mod"), []byte(
			"module example.test/archive-missing\n\ngo 1.26.0\n\nrequire "+sdkModule+" v0.1.0-missing\n"))
		writeArchiveFile(t, filepath.Join(directory, "main.go"), []byte(
			"package main\nimport _ \"github.com/otuschhoff/adbind/ad/discovery\"\nfunc main() {}\n"))
		fresh := proxy
		fresh.cache = filepath.Join(t.TempDir(), "empty-cache")
		command := exec.CommandContext(t.Context(), "go", "build", "-mod=mod", ".")
		command.Dir, command.Env = directory, libraryEnvironment(fresh.environment(runtime.GOOS))
		output, err := command.CombinedOutput()
		var failure *exec.ExitError
		if !errors.As(err, &failure) || !strings.Contains(string(output), "v0.1.0-missing") ||
			!strings.Contains(string(output), "no such file") {
			t.Fatal("absent candidate fell back to checkout/cache/network", err, string(output))
		}
	})
	if output := os.Getenv("ADBIND_LIBRARY_ARCHIVE_OUTPUT"); output != "" && !t.Failed() {
		saveArchiveProxy(t, output, proxy.proxy)
		t.Logf("qualified private file proxy saved to %s; candidates are not published tags", output)
	}
	if !t.Failed() {
		exportDNSQualification(t, proxy, dnsReports)
	}
}

func saveArchiveProxy(t *testing.T, output, source string) {
	t.Helper()
	parent, err := os.OpenRoot(filepath.Dir(output))
	if err == nil {
		defer func() {
			if closeErr := parent.Close(); closeErr != nil {
				t.Error(closeErr)
			}
		}()
		name := filepath.Base(output)
		if mkdirErr := parent.Mkdir(name, 0o777); mkdirErr != nil {
			t.Fatal("candidate output must be a new directory", output, mkdirErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Fatal("open candidate output parent", output, err)
	}
	if err := os.CopyFS(output, os.DirFS(source)); err != nil {
		t.Fatal(err)
	}
}

func TestSDKArchiveGateAndReleaseMetadata(t *testing.T) {
	root := libraryRoot(t)
	tree := openFixtureRoot(t, root)
	for name, required := range map[string][]string{
		"Makefile": {
			"sdk-archive-prerequisites:", "sdk-archive-check:", "ADBIND_LIBRARY_ARCHIVE_PREPARE=1",
			"ADBIND_LIBRARY_ARCHIVES=1 GOWORK=off GOPROXY=off", "sdk-dns-consumer-check: sdk-quality",
			"$(DNS_CONSUMER_GO) test -race -short -shuffle=on -count=3 -timeout=120s ./...",
			"^TestDNSQualification(ReceiptRejectionControls|OutputGuard)",
		},
		".github/workflows/sdk.yml": {
			"'ad/v0.*'", "'ad/**'", "'internal/librarycontract/**'",
			"'internal/ldaptest/**'", "'internal/kdctest/**'",
			"'integration/library-consumers/**'", "contents: read", "make lint-tools sdk-archive-prerequisites",
			"GOPROXY=off make sdk-check", "make sdk-archive-check", "ADBIND_DNS_QUALIFICATION_OUTPUT", "sdk-dns-consumer-check",
		},
		"test/go.mod":  {"module github.com/otuschhoff/adbind/test"},
		"ad/README.md": {"ad/v0.x.y", "MIT license", "GOWORK=off", "empty per-consumer module caches"},
	} {
		body, err := tree.ReadFile(filepath.FromSlash(name))
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range required {
			if !strings.Contains(string(body), text) {
				t.Fatal("missing SDK release metadata/gate", name, text)
			}
		}
	}
	rootLicense, err := tree.ReadFile("LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	sdkLicense, err := tree.ReadFile(filepath.Join("ad", "LICENSE"))
	if err != nil || !bytes.Equal(rootLicense, sdkLicense) || !strings.Contains(string(sdkLicense), "MIT License") {
		t.Fatal("SDK archive lost the approved license", err)
	}
	for _, subdir := range []string{"", "ad", "pki"} {
		sources := candidateSources(t, root, subdir)
		for name := range sources {
			if strings.HasPrefix(name, "test/") || strings.HasPrefix(name, "ad/") || strings.HasPrefix(name, "pki/") ||
				strings.Contains(name, "/vendor/") || strings.HasSuffix(name, ".keytab") {
				t.Fatal("candidate module boundary contains excluded source", name, subdir)
			}
		}
	}
}

func TestSDKArchivePrerequisites(t *testing.T) {
	if os.Getenv("ADBIND_LIBRARY_ARCHIVE_PREPARE") != "1" {
		t.Skip("explicit network prerequisite preparation; does not qualify archives")
	}
	root := libraryRoot(t)
	archivePrerequisites(t, root, false)
	// Cold cross-compilers belong to preparation, not the bounded consumer probes.
	for _, platform := range []string{"linux", "windows"} {
		for _, leaf := range []string{"discovery", "kerberos", "ldap", "combined", "dns", "ad-dns"} {
			command := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-trimpath", "-export", "-deps", "./...")
			command.Dir = filepath.Join(root, "integration", "library-consumers", leaf)
			command.Env = libraryEnvironment(map[string]string{
				"GOWORK": "off", "GOTOOLCHAIN": "local", "GOPROXY": "off", "GOSUMDB": "off",
				"GOOS": platform, "GOARCH": runtime.GOARCH, "CGO_ENABLED": "0",
			})
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("prepare %s/%s consumer compiler cache: %v\n%s", leaf, platform, err, output)
			}
		}
	}
}

func archiveCombinedRuntime(t *testing.T, proxy archiveProxy, directory string) {
	t.Helper()
	options, machine := combinedFixture(t)
	resolver, ok := options.Discovery.Resolver.(combinedResolver)
	if !ok {
		t.Fatal("unexpected fixture resolver")
	}
	dns := combinedDNS(t, resolver)
	ca := filepath.Join(t.TempDir(), "ca.pem")
	writeArchiveFile(t, ca, machine.CAPEM)
	key, err := os.ReadFile(options.Keytab)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(key)
	clear(key)
	readonly := filepath.Join(directory, "readonly")
	if mkdirErr := os.Mkdir(readonly, 0o500); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	run := func(command *exec.Cmd) ([]byte, []byte, error) {
		command.Dir = readonly
		command.Env = libraryEnvironment(map[string]string{
			"HOME": readonly, "TMPDIR": readonly, "LOCALAPPDATA": readonly,
			"KRB5_CONFIG": filepath.Join(readonly, "must-not-read"), "KRB5_KTNAME": filepath.Join(readonly, "wrong-keytab"),
			"GOWORK": "off", "HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1",
		})
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		commandErr := command.Run()
		return stdout.Bytes(), stderr.Bytes(), commandErr
	}
	const consumerName = "consumer-" + runtime.GOOS + ".exe"
	consumer := exec.CommandContext(t.Context(), "../"+consumerName)
	consumer.Args = append(consumer.Args, options.Keytab, ca, dns)
	output, diagnostic, err := run(consumer)
	if err != nil || strings.TrimSpace(string(output)) != "independent combined AD consumer passed" || len(diagnostic) != 0 {
		t.Fatal("archived combined private DNS/KDC/TLS runtime", err, string(output), string(diagnostic))
	}
	qualifyCombinedReplacementRuntime(t, filepath.Join(directory, "consumer-"+runtime.GOOS+".exe"), options, machine)
	example := filepath.Join(directory, "admail.exe")
	archiveCommand(t, directory, proxy.environment(runtime.GOOS), "build", "-mod=readonly", "-o", example, sdkModule+"/examples/admail")
	for _, scenario := range []struct {
		account string
		code    int
	}{{"alice", 0}, {"missing", 3}, {"duplicate", 4}, {"missingmail", 5}, {"multimail", 6}, {"injection", 7}, {"outage", 75}} {
		command := exec.CommandContext(t.Context(), "../admail.exe", "-domain", "example.test")
		command.Args = append(command.Args, "-dns", dns, "-realm", options.Realm, "-principal", options.Principal,
			"-keytab", options.Keytab, "-ca", ca, scenario.account)
		output, diagnostic, runErr := run(command)
		code := 0
		if runErr != nil {
			var failure *exec.ExitError
			if !errors.As(runErr, &failure) {
				t.Fatal(runErr)
			}
			code = failure.ExitCode()
		}
		if code != scenario.code || code == 0 && (string(output) != "alice@example.test\n" || len(diagnostic) != 0) ||
			code != 0 && (len(output) != 0 || len(diagnostic) == 0) {
			t.Fatal("archived recipient output/exit contract", scenario.account, code, string(output), string(diagnostic))
		}
	}
	current, err := os.ReadFile(options.Keytab)
	if err != nil || sha256.Sum256(current) != digest {
		t.Fatal("archived consumer changed provisioned credentials", err)
	}
	clear(current)
	entries, err := os.ReadDir(readonly)
	if err != nil || len(entries) != 0 {
		t.Fatal("archived consumer changed its read-only directory", err, entries)
	}
}
