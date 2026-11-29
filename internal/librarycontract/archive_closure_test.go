package librarycontract

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestArchiveGraphModules(t *testing.T) {
	graph := []byte("example.test/main example.test/dep@v1.1.0\n" +
		"example.test/lib@v1.0.0 example.test/dep@v1.0.0\n" +
		"example.test/main example.test/lib@v1.0.0\n" +
		"example.test/dep@v1.1.0 go@1.26.0\n" +
		"example.test/main toolchain@go1.26.11\n" +
		"example.test/main " + sdkModule + "@" + candidateSDKVersion + "\n" +
		appModule + "@" + candidateAppVersion + " example.test/lib@v1.0.0\n")
	got, err := archiveGraphModules(graph)
	want := []string{"example.test/dep@v1.0.0", "example.test/dep@v1.1.0", "example.test/lib@v1.0.0"}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("modules = %v, %v; want %v", got, err, want)
	}
	for _, invalid := range []string{
		"one", "one two three", "main unversioned", "main @v1.0.0",
		"main example.test/dep@", "main example.test/dep@v1.0.0@extra",
		"main -modfile=elsewhere@v1.0.0", "main example.test/dep@latest",
	} {
		t.Run(invalid, func(t *testing.T) {
			if _, err := archiveGraphModules([]byte(invalid)); err == nil {
				t.Fatal("accepted malformed prerequisite graph")
			}
		})
	}
	if got, err := archiveGraphModules(nil); err != nil || len(got) != 0 {
		t.Fatalf("empty graph = %v, %v", got, err)
	}
}

func TestArchiveGraphPrerequisitesAlternativeVersions(t *testing.T) {
	const dependency = "example.test/alternative"
	const library = "example.test/library"
	const bridge = "example.test/bridge"
	proxy := archiveProxy{
		proxy: t.TempDir(),
		cache: filepath.Join(t.TempDir(), "module-cache"),
	}
	for _, module := range []string{dependency, library} {
		for _, version := range []string{"v1.0.0", "v1.1.0"} {
			list := filepath.Join(proxy.proxy, filepath.FromSlash(module), "@v", "list")
			if version != "v1.0.0" {
				if err := os.Remove(list); err != nil {
					t.Fatal(err)
				}
			}
			manifest := "module " + module + "\n\ngo 1.26.0\n"
			source := "package alternative\n"
			if module == library {
				manifest += "\nrequire " + dependency + " " + version + "\n"
				source = "package library\nimport _ \"" + dependency + "\"\n"
			}
			createCandidateArchive(t, proxy.proxy, module, version, map[string][]byte{
				"go.mod": []byte(manifest),
				"lib.go": []byte(source),
			})
		}
	}
	createCandidateArchive(t, proxy.proxy, bridge, "v1.0.0", map[string][]byte{
		"go.mod": []byte("module " + bridge + "\n\ngo 1.26.0\n\nrequire " + library + " v1.0.0\n"),
		"lib.go": []byte("package bridge\nimport _ \"" + library + "\"\n"),
	})
	root := t.TempDir()
	writeArchiveFile(t, filepath.Join(root, "go.mod"), []byte(
		"module example.test/root\n\ngo 1.26.0\n\nrequire (\n"+
			bridge+" v1.0.0\n"+library+" v1.1.0\n"+dependency+" v1.1.0\n)\n"))
	environment := proxy.environment(runtime.GOOS)
	archiveCommand(t, root, environment, "mod", "download", "all")
	olderArchive := filepath.Join(proxy.cache, "cache", "download",
		filepath.FromSlash(dependency), "@v", "v1.0.0.zip")
	if _, err := os.Stat(olderArchive); !os.IsNotExist(err) {
		t.Fatalf("selected-only preparation unexpectedly fetched older archive: %v", err)
	}
	rootOutput := archiveGraphPrerequisites(t, root, environment)
	if _, err := os.Stat(olderArchive); !os.IsNotExist(err) {
		t.Fatalf("root graph alone unexpectedly covers older transitive archive: %v", err)
	}
	newConsumer := func() string {
		directory := t.TempDir()
		writeArchiveFile(t, filepath.Join(directory, "go.mod"), []byte(
			"module example.test/consumer\n\ngo 1.26.0\n\nrequire "+bridge+" v1.0.0\n"))
		writeArchiveFile(t, filepath.Join(directory, "main.go"), []byte(
			"package main\nimport _ \""+bridge+"\"\nfunc main() {}\n"))
		return directory
	}
	preparation := newConsumer()
	archiveCommand(t, preparation, environment, "mod", "tidy")
	consumerOutput := archiveGraphPrerequisites(t, preparation, environment)
	decoder := json.NewDecoder(bytes.NewReader(append(bytes.Clone(rootOutput), consumerOutput...)))
	versions := make(map[string]bool)
	for decoder.More() {
		var module struct{ Path, Version, Info, GoMod, Zip, Error string }
		if err := decoder.Decode(&module); err != nil {
			t.Fatal(err)
		}
		if module.Error != "" || module.Info == "" || module.GoMod == "" || module.Zip == "" {
			t.Fatalf("incomplete exact prerequisite: %+v", module)
		}
		if module.Path == dependency {
			versions[module.Version] = true
		}
	}
	if !versions["v1.0.0"] || !versions["v1.1.0"] || len(versions) != 2 {
		t.Fatal("did not prepare both root and downstream versions", versions)
	}
	consumer := newConsumer()
	qualified := proxy
	qualified.proxy = t.TempDir()
	seedArchiveProxy(t, qualified.proxy, proxy.cache, [][]byte{rootOutput, consumerOutput})
	fresh := qualified
	fresh.cache = filepath.Join(t.TempDir(), "empty-consumer-cache")
	archiveCommand(t, consumer, fresh.environment(runtime.GOOS), "mod", "tidy")
	selected := archiveCommand(t, consumer, fresh.environment(runtime.GOOS),
		"list", "-mod=readonly", "-m", dependency)
	if strings.TrimSpace(string(selected)) != dependency+" v1.0.0" {
		t.Fatalf("consumer did not select the older exact version: %s", selected)
	}
	archiveCommand(t, consumer, fresh.environment(runtime.GOOS), "build", "-mod=readonly", "./...")
	t.Run("bounded-version-discovery", func(t *testing.T) {
		list := filepath.Join(proxy.proxy, filepath.FromSlash(dependency), "@v", "list")
		if err := os.Remove(list); err != nil {
			t.Fatal(err)
		}
		createCandidateArchive(t, proxy.proxy, dependency, "v1.2.0", map[string][]byte{
			"go.mod": []byte("module " + dependency + "\n\ngo 1.26.0\n"),
			"dep.go": []byte("package alternative\n"),
		})
		archiveCommand(t, root, environment, "mod", "download", dependency+"@v1.2.0")
		bootstrap := t.TempDir()
		seedArchiveProxy(t, bootstrap, proxy.cache, [][]byte{rootOutput})
		lookupEnvironment := proxy.environment(runtime.GOOS)
		lookupEnvironment["GOPROXY"] = archiveProxyURL(bootstrap)
		directory := t.TempDir()
		writeArchiveFile(t, filepath.Join(directory, "go.mod"), []byte(
			"module example.test/unpinned\n\ngo 1.26.0\n"))
		writeArchiveFile(t, filepath.Join(directory, "main.go"), []byte(
			"package main\nimport _ \""+dependency+"\"\nfunc main() {}\n"))
		archiveCommand(t, directory, lookupEnvironment, "mod", "tidy")
		got := archiveCommand(t, directory, lookupEnvironment, "list", "-mod=readonly", "-m", dependency)
		if strings.TrimSpace(string(got)) != dependency+" v1.1.0" {
			t.Fatalf("unrelated warm archive changed bounded discovery: %s", got)
		}
	})
	// Both preparation and a successful consumer have warm caches. Neither may
	// hide a missing upstream archive from another independently empty cache.
	missing := filepath.Join(qualified.proxy, filepath.FromSlash(dependency), "@v", "v1.0.0.zip")
	if err := os.Remove(missing); err != nil {
		t.Fatal(err)
	}
	fresh.cache = filepath.Join(t.TempDir(), "missing-archive-cache")
	command := exec.CommandContext(t.Context(), "go", "mod", "download", "-json", dependency+"@v1.0.0")
	command.Dir = consumer
	command.Env = libraryEnvironment(fresh.environment(runtime.GOOS))
	rejected, err := command.CombinedOutput()
	if err == nil || !bytes.Contains(rejected, []byte("v1.0.0.zip")) ||
		!bytes.Contains(rejected, []byte("file:")) {
		t.Fatalf("missing upstream archive was not rejected by the file proxy: %v\n%s", err, rejected)
	}
}
