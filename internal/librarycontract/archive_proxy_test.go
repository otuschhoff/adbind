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
	candidateAppVersion = "v0.0.0-library-rc.1"
	appModule           = "github.com/otuschhoff/adbind"
)

type archiveProxy struct {
	proxy, cache, root string
}

func archiveCommand(t *testing.T, directory string, environment map[string]string, args ...string) []byte {
	t.Helper()
	command := exec.CommandContext(t.Context(), "go", args...)
	command.Dir = directory
	command.Env = libraryEnvironment(environment)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("archive command %s %v: %v\n%s", directory, args, err, output)
	}
	return output
}

func (proxy archiveProxy) environment(platform string) map[string]string {
	path := filepath.ToSlash(proxy.proxy)
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return map[string]string{
		"GOWORK": "off", "GOTOOLCHAIN": "local", "GOENV": "off", "GOPROXY": (&url.URL{Scheme: "file", Path: path}).String(),
		"GOSUMDB": "off", "GONOSUMDB": "*", "GONOPROXY": "none", "GOPRIVATE": "",
		"GOMODCACHE": proxy.cache, "GOPATH": filepath.Join(filepath.Dir(proxy.cache), "gopath"),
		"GOOS": platform, "GOARCH": "amd64", "CGO_ENABLED": "0", "GOFLAGS": "-modcacherw",
	}
}

func writeArchiveFile(t *testing.T, name string, body []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	file, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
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

func candidateSources(t *testing.T, root string, sdk bool) map[string][]byte {
	t.Helper()
	command := exec.CommandContext(t.Context(), "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	command.Dir = root
	output, err := command.Output()
	if err != nil {
		t.Fatal("candidate source enumeration", err)
	}
	names := strings.Split(strings.TrimSuffix(string(output), "\x00"), "\x00")
	nested := []string{"ad", "test"}
	for _, name := range names {
		if strings.HasSuffix(name, "/go.mod") {
			nested = append(nested, strings.TrimSuffix(name, "/go.mod"))
		}
	}
	result := make(map[string][]byte)
	for _, name := range names {
		source := name
		if sdk {
			if !strings.HasPrefix(name, "ad/") {
				continue
			}
			name = strings.TrimPrefix(name, "ad/")
		} else {
			if slices.ContainsFunc(nested, func(prefix string) bool { return strings.HasPrefix(name, prefix+"/") }) ||
				strings.HasPrefix(name, ".git") || strings.HasPrefix(name, "vendor/") {
				continue
			}
		}
		info, err := os.Lstat(filepath.Join(root, filepath.FromSlash(source)))
		if err != nil {
			t.Fatal(err)
		}
		if !info.Mode().IsRegular() {
			t.Fatal("candidate contains a nonregular tracked source", source)
		}
		body, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(source)))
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
	directory := filepath.Join(proxy, filepath.FromSlash(module), "@v")
	writeArchiveFile(t, filepath.Join(directory, version+".mod"), sources["go.mod"])
	writeArchiveFile(t, filepath.Join(directory, version+".info"),
		[]byte(fmt.Sprintf("{\"Version\":%q,\"Time\":\"2026-01-01T00:00:00Z\"}\n", version)))
	writeArchiveFile(t, filepath.Join(directory, "list"), []byte(version+"\n"))
	var body bytes.Buffer
	writer := zip.NewWriter(&body)
	names := make([]string, 0, len(sources))
	for name := range sources {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		header := &zip.FileHeader{Name: module + "@" + version + "/" + name, Method: zip.Deflate,
			Modified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
		header.SetMode(0644)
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
	writeArchiveFile(t, filepath.Join(directory, version+".zip"), body.Bytes())
}

func prepareArchiveProxy(t *testing.T) archiveProxy {
	t.Helper()
	root, directory := libraryRoot(t), t.TempDir()
	proxy := archiveProxy{root: root, proxy: filepath.Join(directory, "proxy"), cache: filepath.Join(directory, "empty-module-cache")}
	if err := os.MkdirAll(proxy.proxy, 0700); err != nil {
		t.Fatal(err)
	}
	// Only upstream dependency archives are seeded. Neither candidate is copied
	// into the consumer cache; Go must fetch and validate both from the proxy.
	for _, output := range archivePrerequisites(t, root, true) {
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
			if module.Path == sdkModule && module.Error == "" {
				continue
			}
			if module.Error != "" {
				t.Fatal("unexpected bootstrap/download selection", module)
			}
			for suffix, source := range map[string]string{".info": module.Info, ".mod": module.GoMod, ".zip": module.Zip} {
				if source == "" {
					t.Fatal("prepare exact upstream archives before offline qualification", module.Path, suffix)
				}
				download := strings.LastIndex(filepath.ToSlash(source), "/cache/download/")
				if download < 0 {
					t.Fatal("unexpected module cache archive path", source)
				}
				destination := filepath.Join(proxy.proxy, filepath.FromSlash(filepath.ToSlash(source)[download+len("/cache/download/"):]))
				body, err := os.ReadFile(source)
				if err != nil {
					t.Fatal(err)
				}
				existing, err := os.ReadFile(destination)
				if err == nil {
					if !bytes.Equal(existing, body) {
						t.Fatal("conflicting prerequisite archive", destination)
					}
					continue
				}
				if !os.IsNotExist(err) {
					t.Fatal(err)
				}
				writeArchiveFile(t, destination, body)
			}
		}
	}
	cache := strings.TrimSpace(string(archiveCommand(t, root,
		map[string]string{"GOWORK": "off", "GOTOOLCHAIN": "local"}, "env", "GOMODCACHE")))
	lists := make(map[string][]string)
	for _, cwd := range []string{root, filepath.Join(root, "ad")} {
		sums, err := os.ReadFile(filepath.Join(cwd, "go.sum"))
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(sums), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 {
				continue
			}
			if len(fields) != 3 {
				t.Fatal("invalid prerequisite checksum line", line)
			}
			module := escapeModule(fields[0])
			version := escapeModule(strings.TrimSuffix(fields[1], "/go.mod"))
			for _, suffix := range []string{".mod", ".info", ".zip"} {
				relative := filepath.Join(filepath.FromSlash(module), "@v", version+suffix)
				body, err := os.ReadFile(filepath.Join(cache, "cache", "download", relative))
				if os.IsNotExist(err) && suffix != ".mod" {
					continue
				}
				if err != nil {
					t.Fatal("missing exact checksum prerequisite", relative, err)
				}
				destination := filepath.Join(proxy.proxy, relative)
				if _, err := os.Stat(destination); os.IsNotExist(err) {
					writeArchiveFile(t, destination, body)
				} else if err != nil {
					t.Fatal(err)
				}
				if suffix == ".info" && !slices.Contains(lists[module], version) {
					lists[module] = append(lists[module], version)
				}
			}
		}
	}
	for module, versions := range lists {
		slices.Sort(versions)
		writeArchiveFile(t, filepath.Join(proxy.proxy, filepath.FromSlash(module), "@v", "list"),
			[]byte(strings.Join(versions, "\n")+"\n"))
	}
	createCandidateArchive(t, proxy.proxy, sdkModule, candidateSDKVersion, candidateSources(t, root, true))
	app := candidateSources(t, root, false)
	manifest := filepath.Join(directory, "app-manifest")
	if err := os.Mkdir(manifest, 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range app {
		writeArchiveFile(t, filepath.Join(manifest, filepath.FromSlash(name)), body)
	}
	archiveCommand(t, manifest, proxy.environment("linux"), "mod", "edit",
		"-dropreplace="+sdkModule, "-require="+sdkModule+"@"+candidateSDKVersion)
	archiveCommand(t, manifest, proxy.environment("linux"), "mod", "tidy")
	for _, name := range []string{"go.mod", "go.sum"} {
		body, err := os.ReadFile(filepath.Join(manifest, name))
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

func archivePrerequisites(t *testing.T, root string, offline bool) [][]byte {
	t.Helper()
	environment := map[string]string{"GOWORK": "off", "GOTOOLCHAIN": "local"}
	if offline {
		environment["GOPROXY"] = "off"
	}
	var outputs [][]byte
	for _, cwd := range []string{root, filepath.Join(root, "ad")} {
		manifest := t.TempDir()
		for _, name := range []string{"go.mod", "go.sum"} {
			body, err := os.ReadFile(filepath.Join(cwd, name))
			if err != nil {
				t.Fatal(err)
			}
			writeArchiveFile(t, filepath.Join(manifest, name), body)
		}
		if cwd == root {
			archiveCommand(t, manifest, map[string]string{"GOWORK": "off", "GOTOOLCHAIN": "local"},
				"mod", "edit", "-replace="+sdkModule+"="+filepath.ToSlash(filepath.Join(root, "ad")))
		}
		output := archiveCommand(t, manifest, environment,
			"mod", "download", "-json", "all")
		// LDAP-only tidy selects this upstream test dependency independently
		// of the newer version selected by the combined/application graphs.
		output = append(output, archiveCommand(t, manifest, environment,
			"mod", "download", "-json", "github.com/stretchr/testify@v1.8.1")...)
		outputs = append(outputs, output)
	}
	return outputs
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
