package librarycontract

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	candidateSDKVersion = "v0.1.0-rc.1"
	candidatePKIVersion = "v0.1.0-rc.1"
	candidateAppVersion = "v0.0.0-library-rc.1"
	appModule           = "github.com/otuschhoff/adbind"
	pkiModule           = "github.com/otuschhoff/adbind/pki"
)

type archiveProxy struct {
	proxy, cache, root string
}

func archiveCommand(t *testing.T, directory string, environment map[string]string, args ...string) []byte {
	t.Helper()
	if err := validateArchiveCommand(args); err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "go")
	command.Args = append(command.Args, args...)
	command.Dir = directory
	command.Env = libraryEnvironment(environment)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("archive command %s %v: %v\n%s", directory, args, err, output)
	}
	return output
}

func validateArchiveCommand(args []string) error {
	if len(args) == 0 {
		return errors.New("missing archive Go command")
	}
	switch args[0] {
	case "env":
		if len(args) == 2 && (args[1] == "GOMODCACHE" || args[1] == "GOPROXY") {
			return nil
		}
		return fmt.Errorf("unsupported archive Go environment query: %q", args[1:])
	case "build", "list", "test":
	case "mod":
		if len(args) < 2 || !slices.Contains([]string{"download", "edit", "graph", "tidy", "verify"}, args[1]) {
			return fmt.Errorf("unsupported archive Go module command: %q", args[1:])
		}
		args = args[1:]
	default:
		return fmt.Errorf("unsupported archive Go command: %q", args[0])
	}
	for i := 1; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "-diff", "-deps", "-test", "-json", "-m", "-mod=readonly", "-mod=mod", "-short", "-count=1", "-timeout=120s":
		case "-o":
			i++
			if i >= len(args) || args[0] != "build" || !filepath.IsAbs(args[i]) {
				return errors.New("archive Go build output must be an absolute path")
			}
		default:
			if args[0] == "edit" && validArchiveModuleEdit(arg) {
				continue
			}
			if arg == "" || strings.HasPrefix(arg, "-") || strings.ContainsAny(arg, " \t\r\n\x00") {
				return fmt.Errorf("unsupported argument for archive Go %s: %q", args[0], arg)
			}
		}
	}
	return nil
}

func validArchiveModuleEdit(arg string) bool {
	if arg == "-dropreplace="+sdkModule || arg == "-require="+sdkModule+"@"+candidateSDKVersion ||
		arg == "-dropreplace="+pkiModule || arg == "-require="+pkiModule+"@"+candidatePKIVersion {
		return true
	}
	for _, module := range []string{sdkModule, pkiModule, appModule} {
		if path, ok := strings.CutPrefix(arg, "-replace="+module+"="); ok {
			return filepath.IsAbs(filepath.FromSlash(path))
		}
	}
	return false
}

func TestArchiveCommandValidation(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "with spaces", "fixture.exe")
	for _, args := range [][]string{
		{"build", "-mod=readonly", "-o", path, "."},
		{"list", "-deps", "-test", "-json", "./..."},
		{"mod", "edit", "-replace=" + sdkModule + "=" + filepath.ToSlash(filepath.Dir(path))},
		{"mod", "download", "-json", "example.test/module@v1.0.0"},
	} {
		if err := validateArchiveCommand(args); err != nil {
			t.Errorf("rejected %q: %v", args, err)
		}
	}
	for _, args := range [][]string{
		nil,
		{"run", "."},
		{"env", "-w", "GOFLAGS=bad"},
		{"mod", "init"},
		{"build", "-toolexec=other"},
		{"test", "-exec", "other", "./..."},
		{"build", "-o", "relative.exe", "."},
		{"mod", "download", "-modfile=other"},
		{"mod", "edit", "-replace=example.test/module=../../other"},
	} {
		if err := validateArchiveCommand(args); err == nil {
			t.Errorf("accepted unsupported invocation %q", args)
		}
	}
}

func (proxy archiveProxy) environment(platform string) map[string]string {
	return map[string]string{
		"GOWORK": "off", "GOTOOLCHAIN": "local", "GOENV": "off", "GOPROXY": archiveProxyURL(proxy.proxy),
		"GOSUMDB": "off", "GONOSUMDB": "*", "GONOPROXY": "none", "GOPRIVATE": "",
		"GOMODCACHE": proxy.cache, "GOPATH": filepath.Join(filepath.Dir(proxy.cache), "gopath"),
		"GOOS": platform, "GOARCH": "amd64", "CGO_ENABLED": "0", "GOFLAGS": "-modcacherw",
	}
}

func archiveProxyURL(directory string) string {
	path := filepath.ToSlash(directory)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return (&url.URL{Scheme: "file", Path: path}).String()
}

func writeArchiveFile(t *testing.T, path string, body []byte) {
	t.Helper()
	writeRootedArchiveFile(t, openFixtureRoot(t, filepath.Dir(path)), filepath.Base(path), body)
}

func writeRootedArchiveFile(t *testing.T, root *os.Root, name string, body []byte) {
	t.Helper()
	if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := file.Write(body); err != nil {
		t.Fatal(errors.Join(err, file.Close()))
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
}

func candidateSources(t *testing.T, root, subdir string) map[string][]byte {
	t.Helper()
	command := exec.CommandContext(t.Context(), "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	command.Dir = root
	output, err := command.Output()
	if err != nil {
		t.Fatal("candidate source enumeration", err)
	}
	names := strings.Split(strings.TrimSuffix(string(output), "\x00"), "\x00")
	nested := []string{"ad", "pki", "test"}
	for _, name := range names {
		if strings.HasSuffix(name, "/go.mod") {
			nested = append(nested, strings.TrimSuffix(name, "/go.mod"))
		}
	}
	result := make(map[string][]byte)
	tree := openFixtureRoot(t, root)
	for _, name := range names {
		source := name
		if subdir != "" {
			prefix := subdir + "/"
			if !strings.HasPrefix(name, prefix) {
				continue
			}
			name = strings.TrimPrefix(name, prefix)
		} else if slices.ContainsFunc(nested, func(prefix string) bool { return strings.HasPrefix(name, prefix+"/") }) ||
			strings.HasPrefix(name, ".git") || strings.HasPrefix(name, "vendor/") {
			continue
		}
		source = filepath.FromSlash(source)
		info, err := tree.Lstat(source)
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() {
			t.Fatal("candidate contains a nonregular tracked source", source)
		}
		body, err := tree.ReadFile(source)
		if err != nil {
			t.Fatal(err)
		}
		result[name] = body
	}
	if len(result["go.mod"]) == 0 || len(result["LICENSE"]) == 0 {
		t.Fatal("candidate requires its own manifest and approved license")
	}
	return result
}

func createCandidateArchive(t *testing.T, proxy, module, version string, sources map[string][]byte) {
	t.Helper()
	root := openFixtureRoot(t, proxy)
	directory := filepath.Join(filepath.FromSlash(module), "@v")
	writeRootedArchiveFile(t, root, filepath.Join(directory, version+".mod"), sources["go.mod"])
	writeRootedArchiveFile(t, root, filepath.Join(directory, version+".info"),
		[]byte(fmt.Sprintf("{\"Version\":%q,\"Time\":\"2026-01-01T00:00:00Z\"}\n", version)))
	writeRootedArchiveFile(t, root, filepath.Join(directory, "list"), []byte(version+"\n"))
	var body bytes.Buffer
	writer := zip.NewWriter(&body)
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		header := &zip.FileHeader{
			Name: module + "@" + version + "/" + name, Method: zip.Deflate,
			Modified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		}
		header.SetMode(0o644)
		file, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := file.Write(sources[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	writeRootedArchiveFile(t, root, filepath.Join(directory, version+".zip"), body.Bytes())
}

func prepareArchiveProxy(t *testing.T) archiveProxy {
	t.Helper()
	root, directory := libraryRoot(t), t.TempDir()
	proxy := archiveProxy{root: root, proxy: filepath.Join(directory, "proxy"), cache: filepath.Join(directory, "empty-module-cache")}
	if err := os.MkdirAll(proxy.proxy, 0o700); err != nil {
		t.Fatal(err)
	}
	outputs, cache := archivePrerequisites(t, root, true)
	seedArchiveProxy(t, proxy.proxy, cache, outputs)
	createCandidateArchive(t, proxy.proxy, sdkModule, candidateSDKVersion, candidateSources(t, root, "ad"))
	pki := candidateSources(t, root, "pki")
	pkiManifest := filepath.Join(directory, "pki-manifest")
	if err := os.Mkdir(pkiManifest, 0o700); err != nil {
		t.Fatal(err)
	}
	pkiManifestRoot := openFixtureRoot(t, pkiManifest)
	for name, body := range pki {
		writeRootedArchiveFile(t, pkiManifestRoot, filepath.FromSlash(name), body)
	}
	archiveCommand(t, pkiManifest, proxy.environment("linux"), "mod", "edit",
		"-dropreplace="+sdkModule, "-require="+sdkModule+"@"+candidateSDKVersion)
	archiveCommand(t, pkiManifest, proxy.environment("linux"), "mod", "tidy")
	for _, name := range []string{"go.mod", "go.sum"} {
		body, err := pkiManifestRoot.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		pki[name] = body
	}
	var pkiSpec struct{ Replace []json.RawMessage }
	if err := json.Unmarshal(archiveCommand(t, pkiManifest, proxy.environment("linux"), "mod", "edit", "-json"), &pkiSpec); err != nil || len(pkiSpec.Replace) != 0 {
		t.Fatal("PKI candidate retains replacement", err, pkiSpec)
	}
	createCandidateArchive(t, proxy.proxy, pkiModule, candidatePKIVersion, pki)
	app := candidateSources(t, root, "")
	manifest := filepath.Join(directory, "app-manifest")
	if err := os.Mkdir(manifest, 0o700); err != nil {
		t.Fatal(err)
	}
	manifestRoot := openFixtureRoot(t, manifest)
	for name, body := range app {
		writeRootedArchiveFile(t, manifestRoot, filepath.FromSlash(name), body)
	}
	archiveCommand(t, manifest, proxy.environment("linux"), "mod", "edit",
		"-dropreplace="+sdkModule, "-require="+sdkModule+"@"+candidateSDKVersion,
		"-dropreplace="+pkiModule, "-require="+pkiModule+"@"+candidatePKIVersion)
	archiveCommand(t, manifest, proxy.environment("linux"), "mod", "tidy")
	for _, name := range []string{"go.mod", "go.sum"} {
		body, err := manifestRoot.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		app[name] = body
	}
	var specification struct{ Replace []json.RawMessage }
	if err := json.Unmarshal(archiveCommand(t, manifest, proxy.environment("linux"), "mod", "edit", "-json"), &specification); err != nil || len(specification.Replace) != 0 {
		t.Fatal("application candidate retains replacement", err, specification)
	}
	createCandidateArchive(t, proxy.proxy, appModule, candidateAppVersion, app)
	return proxy
}

func seedArchiveProxy(t *testing.T, directory, cache string, outputs [][]byte) {
	t.Helper()
	proxy := openFixtureRoot(t, directory)
	downloads := openFixtureRoot(t, filepath.Join(cache, "cache", "download"))
	// Only upstream dependency archives are seeded. Neither candidate is copied
	// into the consumer cache; Go must fetch and validate both from the proxy.
	lists := make(map[string][]string)
	for _, output := range outputs {
		decoder := json.NewDecoder(bytes.NewReader(output))
		for {
			var module struct {
				Path, Version, Info, GoMod, Zip string
				Error                           string
			}
			if err := decoder.Decode(&module); err == io.EOF {
				break
			} else if err != nil {
				t.Fatal(err)
			}
			if (module.Path == sdkModule || module.Path == pkiModule || module.Path == appModule) && module.Error == "" {
				continue
			}
			if module.Error != "" {
				t.Fatal("unexpected bootstrap/download selection", module)
			}
			modulePath := escapeModule(module.Path)
			if !slices.Contains(lists[modulePath], module.Version) {
				lists[modulePath] = append(lists[modulePath], module.Version)
			}
			for suffix, source := range map[string]string{".info": module.Info, ".mod": module.GoMod, ".zip": module.Zip} {
				if source == "" {
					t.Fatal("prepare exact upstream archives before offline qualification", module.Path, suffix)
				}
				destination, err := filepath.Rel(downloads.Name(), source)
				if err != nil || !filepath.IsLocal(destination) {
					t.Fatal("unexpected module cache archive path", source)
				}
				body, err := downloads.ReadFile(destination)
				if err != nil {
					t.Fatal(err)
				}
				existing, err := proxy.ReadFile(destination)
				if err == nil {
					if !bytes.Equal(existing, body) {
						t.Fatal("conflicting prerequisite archive", destination)
					}
					continue
				}
				if !os.IsNotExist(err) {
					t.Fatal(err)
				}
				writeRootedArchiveFile(t, proxy, destination, body)
			}
		}
	}
	for module, versions := range lists {
		slices.Sort(versions)
		writeRootedArchiveFile(t, proxy, filepath.Join(filepath.FromSlash(module), "@v", "list"),
			[]byte(strings.Join(versions, "\n")+"\n"))
	}
}

func archivePrerequisites(t *testing.T, root string, offline bool) ([][]byte, string) {
	t.Helper()
	environment := map[string]string{
		"GOWORK": "off", "GOTOOLCHAIN": "local", "GOENV": "off", "GOFLAGS": "",
	}
	if offline {
		environment["GOPROXY"] = "off"
		environment["GOSUMDB"] = "off"
		environment["GONOSUMDB"] = "*"
		environment["GONOPROXY"] = "none"
		environment["GOPRIVATE"] = ""
	}
	cache := strings.TrimSpace(string(archiveCommand(t, root, environment, "env", "GOMODCACHE")))
	var outputs [][]byte
	for _, cwd := range []string{root, filepath.Join(root, "ad"), filepath.Join(root, "pki")} {
		manifest := t.TempDir()
		source := openFixtureRoot(t, cwd)
		destination := openFixtureRoot(t, manifest)
		for _, name := range []string{"go.mod", "go.sum"} {
			body, err := source.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			writeRootedArchiveFile(t, destination, name, body)
		}
		switch cwd {
		case root:
			archiveCommand(t, manifest, environment,
				"mod", "edit",
				"-replace="+sdkModule+"="+filepath.ToSlash(filepath.Join(root, "ad")),
				"-replace="+pkiModule+"="+filepath.ToSlash(filepath.Join(root, "pki")))
		case filepath.Join(root, "pki"):
			archiveCommand(t, manifest, environment,
				"mod", "edit",
				"-replace="+sdkModule+"="+filepath.ToSlash(filepath.Join(root, "ad")))
		}
		outputs = append(outputs, archiveGraphPrerequisites(t, manifest, environment))
	}
	bootstrap := t.TempDir()
	seedArchiveProxy(t, bootstrap, cache, outputs)
	// A missing test import can require a version-list query even with warm
	// archives. Bound that discovery to the manifests, not unrelated cache files.
	lookupProxy := archiveProxyURL(bootstrap)
	if !offline {
		upstream := strings.TrimSpace(string(archiveCommand(t, root, environment, "env", "GOPROXY")))
		lookupProxy += "," + upstream
	}
	environment["GOPROXY"] = lookupProxy
	for _, leaf := range []string{"discovery", "kerberos", "ldap", "combined", "dns", "ad-dns", "application"} {
		manifest := archiveConsumerSource(t, root, leaf)
		// Source replacements discover upstream prerequisites only; qualification
		// consumers independently require archives from a private file proxy.
		args := []string{"mod", "edit", "-replace=" + sdkModule + "=" + filepath.ToSlash(filepath.Join(root, "ad"))}
		if leaf == "application" {
			args = append(args,
				"-replace="+pkiModule+"="+filepath.ToSlash(filepath.Join(root, "pki")),
				"-replace="+appModule+"="+filepath.ToSlash(root))
		}
		archiveCommand(t, manifest, environment, args...)
		archiveCommand(t, manifest, environment, "mod", "tidy")
		outputs = append(outputs, archiveGraphPrerequisites(t, manifest, environment))
	}
	return outputs, cache
}

func archiveGraphPrerequisites(t *testing.T, directory string, environment map[string]string) []byte {
	t.Helper()
	output := archiveCommand(t, directory, environment, "mod", "download", "-json", "all")
	graph := archiveCommand(t, directory, environment, "mod", "graph")
	modules, err := archiveGraphModules(graph)
	if err != nil {
		t.Fatal(err)
	}
	if len(modules) != 0 {
		args := append([]string{"mod", "download", "-json"}, modules...)
		output = append(output, archiveCommand(t, directory, environment, args...)...)
	}
	return output
}

func archiveGraphModules(graph []byte) ([]string, error) {
	modules := make(map[string]bool)
	for _, line := range strings.Split(strings.TrimSpace(string(graph)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		edge := strings.Fields(line)
		if len(edge) != 2 {
			return nil, fmt.Errorf("invalid prerequisite graph edge %q", line)
		}
		for position, node := range edge {
			name, version, versioned := strings.Cut(node, "@")
			if !versioned && position == 0 {
				continue
			}
			if !versioned || name == "" || version == "" || strings.Contains(version, "@") {
				return nil, fmt.Errorf("invalid prerequisite graph module %q", node)
			}
			if name != appModule && name != sdkModule && name != pkiModule && name != "go" && name != "toolchain" {
				if strings.HasPrefix(name, "-") || !strings.HasPrefix(version, "v") {
					return nil, fmt.Errorf("invalid prerequisite graph module operand %q", node)
				}
				modules[node] = true
			}
		}
	}
	result := make([]string, 0, len(modules))
	for module := range modules {
		result = append(result, module)
	}
	slices.Sort(result)
	return result, nil
}

func escapeModule(value string) string {
	var escaped strings.Builder
	for _, letter := range value {
		if letter >= 'A' && letter <= 'Z' {
			escaped.WriteByte('!')
			escaped.WriteRune(letter + ('a' - 'A'))
		} else {
			escaped.WriteRune(letter)
		}
	}
	return escaped.String()
}
