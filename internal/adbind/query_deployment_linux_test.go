//go:build linux

package adbind

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

const deploymentContractPath = "../../internal/querytest/testdata/query_deployment_images.json"

type deploymentBinary struct {
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	ELFClass int    `json:"elf_class"`
}

type deploymentContract struct {
	Schema int               `json:"schema"`
	Scope  string            `json:"scope"`
	Images map[string]string `json:"images"`
}

type deploymentNSSResult struct {
	Found   bool
	Error   int
	Name    string
	UID     uint32
	GID     uint32
	Gecos   string
	Members []string
}

type deploymentReceipt struct {
	Schema           int
	Scope            string
	Profile          string
	ImageID          string
	CandidateSHA256  string
	ClientSHA256     string
	ELFClass         int
	Race             bool
	OriginalVersion  string
	PersistentBypass string
	SourceSHA256     string
	Toolchain        string
	ExtensionHashes  map[string]string
	Checks           []string
	BootedManager    bool
}

type deploymentOriginalTuple struct {
	ID           string                          `json:"id"`
	ImageID      string                          `json:"image_id"`
	ELFClass     int                             `json:"elf_class"`
	ModulePath   string                          `json:"module_path"`
	ModuleSHA256 string                          `json:"module_sha256"`
	UserDBCTL    deploymentBinary                `json:"userdbctl"`
	LibraryPath  string                          `json:"ld_library_path"`
	Libraries    []struct{ Path, SHA256 string } `json:"libraries"`
}

type deploymentOriginalInventory struct {
	Schema            int                       `json:"schema"`
	EvidenceDirectory string                    `json:"evidence_directory"`
	Tuples            []deploymentOriginalTuple `json:"tuples"`
}

func deploymentOriginals(t testing.TB, kind, path string) deploymentOriginalInventory {
	t.Helper()
	var actual, pinned deploymentOriginalInventory
	deploymentReadJSON(t, path, &actual)
	deploymentReadJSON(t, "../../pkg/protocol/testdata/query_profiles/"+kind+"_clients.json", &pinned)
	directory := actual.EvidenceDirectory
	actual.EvidenceDirectory, pinned.EvidenceDirectory = "", ""
	if !reflect.DeepEqual(actual, pinned) || !filepath.IsAbs(directory) {
		t.Fatal("original deployment client inventory differs from the frozen contract", kind)
	}
	actual.EvidenceDirectory = directory
	return actual
}

func deploymentTuple(inventory deploymentOriginalInventory, id string) (deploymentOriginalTuple, bool) {
	for _, tuple := range inventory.Tuples {
		if tuple.ID == id {
			return tuple, true
		}
	}
	return deploymentOriginalTuple{}, false
}

func deploymentValidateContract(contract deploymentContract) error {
	if contract.Schema != 1 || contract.Scope != "isolated-container-rehearsal-not-booted-host" ||
		len(contract.Images) != len(protocol.NativeWinbindProfiles()) {
		return fmt.Errorf("invalid deployment image contract")
	}
	seen := make(map[string]bool)
	for _, profile := range protocol.NativeWinbindProfiles() {
		image := contract.Images[profile.ID()]
		digest, err := hex.DecodeString(strings.TrimPrefix(image, "sha256:"))
		if err != nil || len(digest) != 32 || !strings.HasPrefix(image, "sha256:") || seen[image] {
			return fmt.Errorf("missing, mutable or duplicate deployment image %s", profile.ID())
		}
		seen[image] = true
	}
	return nil
}

func deploymentRequiredChecks(id string) []string {
	checks := []string{
		"original-sssd-public-libc", "live-socket-takeover-refused", "positive-mmap-cache",
		"fresh-process-cache-bypass", "persistent-client-bypass-observed", "sssd-nss-order-failure-restart",
		"winbind-nss-order-failure-restart", "candidate-process-restart", "original-sssd-rollback", "exact-container-configuration-rollback",
	}
	if slices.Contains([]string{"ubuntu2204-amd64", "ubuntu2404-amd64", "debian12-amd64", "debian13-amd64", "debian12-i386"}, id) {
		checks = append(checks, "nslcd-nss-order-failure-restart")
	}
	if id != "ubuntu2204-amd64" && id != "rocky9-amd64" {
		checks = append(checks, "userdb-default-discovery-failure-restart")
	}
	slices.Sort(checks)
	return checks
}

func deploymentReadJSON(t testing.TB, path string, value any) {
	t.Helper()
	root := openLinuxFixtureRoot(t, filepath.Dir(path))
	data, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, value); err != nil {
		t.Fatal(path, err)
	}
}

func deploymentHash(t testing.TB, path string, expected string, class int) string {
	t.Helper()
	root := openLinuxFixtureRoot(t, filepath.Dir(path))
	data, err := root.ReadFile(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	actual := hex.EncodeToString(sum[:])
	if expected != "" && expected != actual {
		t.Fatal("deployment artifact differs from its frozen receipt", path, actual)
	}
	if class != 0 && (len(data) < 5 || string(data[:4]) != "\x7fELF" || int(data[4]) != class) {
		t.Fatal("deployment artifact has the wrong ELF ABI", path, class)
	}
	return actual
}

func deploymentValidateIsolation(pid int, docker, contract bool) error {
	if pid != 1 || !docker || !contract {
		return fmt.Errorf("deployment mutations require PID 1 in the marked disposable container")
	}
	return nil
}

func TestLinuxQueryDeploymentContract(t *testing.T) {
	var contract deploymentContract
	deploymentReadJSON(t, deploymentContractPath, &contract)
	if err := deploymentValidateContract(contract); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*deploymentContract){
		func(c *deploymentContract) { c.Schema = 0 },
		func(c *deploymentContract) { c.Scope = "booted-host" },
		func(c *deploymentContract) { delete(c.Images, "debian12-amd64") },
		func(c *deploymentContract) { c.Images["debian12-amd64"] = "debian:stable" },
		func(c *deploymentContract) { c.Images["debian12-amd64"] = "sha256:invalid" },
		func(c *deploymentContract) { c.Images["debian12-amd64"] = c.Images["debian13-amd64"] },
	} {
		invalid := contract
		invalid.Images = maps.Clone(contract.Images)
		mutate(&invalid)
		if deploymentValidateContract(invalid) == nil {
			t.Fatal("invalid deployment contract accepted", invalid)
		}
	}
	for _, kind := range []string{"nslcd", "userdb"} {
		var original deploymentOriginalInventory
		deploymentReadJSON(t, "../../pkg/protocol/testdata/query_profiles/"+kind+"_clients.json", &original)
		for _, profile := range protocol.NativeWinbindProfiles() {
			tuple, available := deploymentTuple(original, profile.ID())
			check := "nslcd-nss-order-failure-restart"
			if kind == "userdb" {
				check = "userdb-default-discovery-failure-restart"
				if available && "/original"+tuple.UserDBCTL.Path != deploymentUserDBCTL {
					t.Fatal("frozen userdbctl path does not match the deployed executable", profile.ID(), tuple.UserDBCTL.Path)
				}
			}
			if slices.Contains(deploymentRequiredChecks(profile.ID()), check) != available {
				t.Fatal("required deployment checks disagree with frozen availability", kind, profile.ID())
			}
		}
	}
	for _, input := range []struct {
		pid              int
		docker, contract bool
	}{{2, true, true}, {1, false, true}, {1, true, false}, {0, false, false}} {
		if deploymentValidateIsolation(input.pid, input.docker, input.contract) == nil {
			t.Fatal("unsafe deployment environment accepted", input)
		}
	}
	if err := deploymentValidateIsolation(1, true, true); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxQueryDeploymentMatrix(t *testing.T) {
	if os.Getenv("ADBIND_QUERY_REHEARSAL") != "1" {
		t.Skip("requires restored frozen disposable Docker client images")
	}
	var contract deploymentContract
	deploymentReadJSON(t, deploymentContractPath, &contract)
	if err := deploymentValidateContract(contract); err != nil {
		t.Fatal(err)
	}
	nslcdPath, userdbPath := os.Getenv("ADBIND_NSLCD_CLIENT_INVENTORY"), os.Getenv("ADBIND_USERDB_CLIENT_INVENTORY")
	if nslcdPath == "" || userdbPath == "" {
		t.Fatal("container rehearsals require ADBIND_NSLCD_CLIENT_INVENTORY and ADBIND_USERDB_CLIENT_INVENTORY")
	}
	nslcd, userdb := deploymentOriginals(t, "nslcd", nslcdPath), deploymentOriginals(t, "userdb", userdbPath)
	race := os.Getenv("ADBIND_QUERY_REHEARSAL_RACE") == "1"
	binary := deploymentBuildCandidate(t, race)
	candidateSHA := deploymentHash(t, binary, "", 2)
	var receipts []deploymentReceipt
	for _, profile := range protocol.NativeWinbindProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			image := contract.Images[profile.ID()]
			if image == "" {
				t.Fatal("missing immutable deployment image", profile.ID())
			}
			contract, err := filepath.Abs(deploymentContractPath)
			if err != nil {
				t.Fatal(err)
			}
			frozen, err := filepath.Abs(filepath.Join("../../pkg/protocol/testdata/query_profiles", profile.ID()+".json"))
			if err != nil {
				t.Fatal(err)
			}
			source, err := filepath.Abs("../../internal/querytest/testdata/nss_deployment_client.c")
			if err != nil {
				t.Fatal(err)
			}
			name := "adbind-lq082-" + strings.ToLower(rand.Text())
			mounts := []deploymentMount{
				{source: binary, target: "/candidate"},
				{source: contract, target: "/deployment-contract.json"},
				{source: frozen, target: "/deployment-profile.json"},
				{source: source, target: "/deployment-client.c"},
			}
			for _, extension := range []struct {
				kind, destination string
				inventory         deploymentOriginalInventory
			}{{"nslcd", "/nslcd-original", nslcd}, {"userdb", "/original", userdb}} {
				tuple, ok := deploymentTuple(extension.inventory, profile.ID())
				if !ok {
					continue
				}
				if tuple.ImageID != image {
					t.Fatal("original extension uses a different frozen image", extension.kind)
				}
				root := filepath.Join(extension.inventory.EvidenceDirectory, profile.ID(), "root")
				pin, absErr := filepath.Abs("../../pkg/protocol/testdata/query_profiles/" + extension.kind + "_clients.json")
				if absErr != nil {
					t.Fatal(absErr)
				}
				mounts = append(mounts, deploymentMount{source: root, target: extension.destination},
					deploymentMount{source: pin, target: "/" + extension.kind + "-profile.json"})
			}
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			command, err := deploymentRunCommand(ctx, name, image, profile.ID(), race, mounts)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				remove, removeErr := deploymentRemoveCommand(ctx, name)
				if removeErr != nil {
					t.Error(removeErr)
					return
				}
				output, commandCombinedOutputErr := remove.CombinedOutput()
				if commandCombinedOutputErr != nil && strings.TrimSpace(string(output)) != "Error response from daemon: No such container: "+name {
					t.Errorf("remove owned deployment container %s: %v\n%s", name, commandCombinedOutputErr, output)
				}
			})
			output, err := command.CombinedOutput()
			t.Logf("isolated profile=%s image=%s nested-race=%t\n%s", profile.ID(), image, race, output)
			if err != nil {
				t.Fatal("disposable deployment rehearsal failed", err)
			}
			found := 0
			for _, line := range strings.Split(string(output), "\n") {
				if !strings.HasPrefix(line, "LQ082_RECEIPT=") {
					continue
				}
				var receipt deploymentReceipt
				if err := json.Unmarshal([]byte(strings.TrimPrefix(line, "LQ082_RECEIPT=")), &receipt); err != nil {
					t.Fatal(err)
				}
				if receipt.Profile != profile.ID() || receipt.CandidateSHA256 != candidateSHA ||
					receipt.ImageID != image || receipt.Race != race || receipt.BootedManager ||
					receipt.Schema != 1 || receipt.Scope != "isolated-container-rehearsal-not-booted-host" {
					t.Fatal("deployment receipt does not describe the actual execution", receipt)
				}
				slices.Sort(receipt.Checks)
				if !slices.Equal(receipt.Checks, deploymentRequiredChecks(profile.ID())) ||
					receipt.SourceSHA256 != deploymentHash(t, source, "", 0) ||
					receipt.Toolchain != runtime.Version() || receipt.OriginalVersion == "" ||
					(receipt.PersistentBypass != "candidate" && receipt.PersistentBypass != "original-restart-required") {
					t.Fatal("incomplete or unverifiable deployment receipt", receipt)
				}
				class := 2
				if profile.ID() == "debian12-i386" {
					class = 1
				}
				if receipt.ELFClass != class || len(receipt.ClientSHA256) != 64 {
					t.Fatal("deployment caller ABI or digest is missing", receipt)
				}
				expectedHashes := map[string]string{}
				if tuple, ok := deploymentTuple(nslcd, profile.ID()); ok {
					expectedHashes["nslcd"] = tuple.ModuleSHA256
				}
				if tuple, ok := deploymentTuple(userdb, profile.ID()); ok {
					expectedHashes["userdbctl"] = tuple.UserDBCTL.SHA256
				}
				if !reflect.DeepEqual(receipt.ExtensionHashes, expectedHashes) {
					t.Fatal("deployment extension receipt is incomplete", receipt.ExtensionHashes)
				}
				receipts = append(receipts, receipt)
				found++
			}
			if found != 1 {
				t.Fatal("missing or duplicate executed deployment receipt", found)
			}
		})
	}
	if path := os.Getenv("ADBIND_QUERY_REHEARSAL_OUTPUT"); path != "" {
		writeDeploymentReceipt(t, path, contract.Scope, len(contract.Images), receipts)
	}
}

func deploymentBuildCandidate(t *testing.T, race bool) string {
	t.Helper()
	root := openLinuxFixtureRoot(t, privateFixtureDirectory(t))
	dir, err := root.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer closeLinuxFixture(t, dir)

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	const candidate = "deployment.test"
	// Scope the compiler's output to the open private directory (child fd 3),
	// rather than passing a host path that the child must resolve again.
	const output = "/proc/self/fd/3/" + candidate
	var build *exec.Cmd
	cgo := "0"
	if race {
		build = exec.CommandContext(ctx, "go", "test", "-c", "-race", "-o", output, ".")
		cgo = "1"
	} else {
		build = exec.CommandContext(ctx, "go", "test", "-c", "-o", output, ".")
	}
	build.ExtraFiles = []*os.File{dir}
	build.Env = append(build.Environ(), "CGO_ENABLED="+cgo)
	if body, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build deployment candidate: %v\n%s", err, body)
	}
	return filepath.Join(root.Name(), candidate)
}

func TestDeploymentBuildCandidate(t *testing.T) {
	if testing.Short() || runtime.GOARCH != "amd64" {
		t.Skip("compiles the AMD64 deployment candidate")
	}
	// Only require a C toolchain if this test suite was already built with -race.
	wantRace := deploymentRaceEnabled(t)
	binary := deploymentBuildCandidate(t, wantRace)
	deploymentHash(t, binary, "", 2)
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	var raceEnabled, cgoEnabled bool
	for _, setting := range info.Settings {
		switch setting.Key {
		case "-race":
			raceEnabled = setting.Value == "true"
		case "CGO_ENABLED":
			cgoEnabled = setting.Value == "1"
		}
	}
	if raceEnabled != wantRace || cgoEnabled != wantRace {
		t.Fatalf("unexpected candidate build settings: race=%t cgo=%t", raceEnabled, cgoEnabled)
	}
}

type deploymentMount struct {
	source, target string
}

func deploymentContainerName(name string) bool {
	suffix, ok := strings.CutPrefix(name, "adbind-lq082-")
	return ok && len(suffix) == 26 && strings.IndexFunc(suffix, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '2' || r > '7')
	}) < 0
}

func deploymentRemoveCommand(ctx context.Context, name string) (*exec.Cmd, error) {
	if !deploymentContainerName(name) {
		return nil, fmt.Errorf("invalid deployment container name %q", name)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "--", "/usr/bin/docker",
		"--host=unix:///var/run/docker.sock", "rm", "--force", "--")
	cmd.Args = append(cmd.Args, name)
	return cmd, nil
}

func deploymentRunCommand(
	ctx context.Context,
	name, image, profile string,
	race bool,
	mounts []deploymentMount,
) (*exec.Cmd, error) {
	digest, hasDigest := strings.CutPrefix(image, "sha256:")
	if _, err := hex.DecodeString(digest); err != nil || len(digest) != 64 || !hasDigest {
		return nil, fmt.Errorf("invalid deployment image %q", image)
	}
	if !deploymentContainerName(name) || !slices.ContainsFunc(protocol.NativeWinbindProfiles(), func(p protocol.NativeWinbindProfile) bool {
		return p.ID() == profile
	}) {
		return nil, fmt.Errorf("invalid deployment container or profile")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "--", "/usr/bin/docker",
		"--host=unix:///var/run/docker.sock", "run", "--rm", "--pull=never", "--network=none",
		"--cap-drop=ALL", "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=CHOWN", "--cap-add=KILL",
		"--cap-add=DAC_OVERRIDE", "--cap-add=FOWNER", "--security-opt=no-new-privileges",
		"--pids-limit=128", "--memory=512m", "--cpus=2", "--tmpfs", "/run:mode=755", "--tmpfs", "/tmp:mode=1777",
		"--tmpfs", "/work:exec,mode=755", "--env", "GOMAXPROCS=2", "--entrypoint=/candidate")
	cmd.Args = append(cmd.Args, "--name="+name, "--env=ADBIND_QUERY_DEPLOYMENT_PROFILE="+profile,
		fmt.Sprintf("--env=ADBIND_QUERY_DEPLOYMENT_RACE=%t", race))
	seen := make(map[string]bool, len(mounts))
	for _, mount := range mounts {
		switch mount.target {
		case "/candidate", "/deployment-contract.json", "/deployment-profile.json", "/deployment-client.c",
			"/nslcd-original", "/original", "/nslcd-profile.json", "/userdb-profile.json":
		default:
			return nil, fmt.Errorf("unexpected deployment mount target %q", mount.target)
		}
		// Docker parses --mount as CSV; a comma in a path would add fields.
		if !filepath.IsAbs(mount.source) || filepath.Clean(mount.source) != mount.source ||
			strings.ContainsAny(mount.source, ",\"\r\n\x00") || seen[mount.target] {
			return nil, fmt.Errorf("invalid deployment mount %q at %q", mount.source, mount.target)
		}
		seen[mount.target] = true
		cmd.Args = append(cmd.Args, "--mount=type=bind,src="+mount.source+",dst="+mount.target+",readonly")
	}
	cmd.Args = append(cmd.Args, "--", image, "-test.run=^TestLinuxQueryDeploymentContainer$", "-test.v", "-test.timeout=110s")
	return cmd, nil
}

func TestDeploymentDockerCommandsRejectUnsafeInputs(t *testing.T) {
	t.Parallel()
	name := "adbind-lq082-" + strings.ToLower(rand.Text())
	image := "sha256:" + strings.Repeat("a", 64)
	profile := protocol.NativeWinbindProfiles()[0].ID()
	mounts := []deploymentMount{{source: "/fixtures/with spaces", target: "/candidate"}}

	run, err := deploymentRunCommand(t.Context(), name, image, profile, true, mounts)
	if err != nil {
		t.Fatal(err)
	}
	if run.Path != "/usr/bin/sudo" ||
		!slices.Equal(run.Args[:6], []string{"/usr/bin/sudo", "-n", "--", "/usr/bin/docker", "--host=unix:///var/run/docker.sock", "run"}) ||
		!slices.Contains(run.Args, "--mount=type=bind,src=/fixtures/with spaces,dst=/candidate,readonly") ||
		!slices.Equal(run.Args[len(run.Args)-5:], []string{"--", image, "-test.run=^TestLinuxQueryDeploymentContainer$", "-test.v", "-test.timeout=110s"}) {
		t.Fatal(run.Args)
	}
	remove, err := deploymentRemoveCommand(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(remove.Args[5:], []string{"rm", "--force", "--", name}) {
		t.Fatal(remove.Args)
	}
	if _, err := deploymentRemoveCommand(t.Context(), "--force"); err == nil {
		t.Fatal("accepted a non-fixture container name")
	}
	for _, invalid := range []struct {
		label, name, image, profile string
		mounts                      []deploymentMount
	}{
		{label: "mutable image", name: name, image: "latest", profile: profile, mounts: mounts},
		{label: "unknown profile", name: name, image: image, profile: "other", mounts: mounts},
		{label: "unexpected name", name: "unrelated", image: image, profile: profile, mounts: mounts},
		{label: "CSV injection", name: name, image: image, profile: profile, mounts: []deploymentMount{{source: "/fixtures,src=/etc", target: "/candidate"}}},
		{label: "relative path", name: name, image: image, profile: profile, mounts: []deploymentMount{{source: "fixtures", target: "/candidate"}}},
		{label: "unexpected target", name: name, image: image, profile: profile, mounts: []deploymentMount{{source: "/fixtures", target: "/etc"}}},
		{label: "duplicate target", name: name, image: image, profile: profile, mounts: append(slices.Clone(mounts), mounts...)},
	} {
		t.Run(invalid.label, func(t *testing.T) {
			if _, err := deploymentRunCommand(t.Context(), invalid.name, invalid.image, invalid.profile, true, invalid.mounts); err == nil {
				t.Fatal("accepted an invalid deployment command")
			}
		})
	}
}

func writeDeploymentReceipt(t *testing.T, path, scope string, expected int, receipts []deploymentReceipt) {
	t.Helper()
	summary := struct {
		Schema   int
		Complete bool
		Scope    string
		Receipts []deploymentReceipt
	}{Schema: 1, Complete: len(receipts) == expected && !t.Failed(), Scope: scope, Receipts: receipts}
	body, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := persistDeploymentReceipt(path, append(body, '\n')); err != nil {
		t.Fatal(err)
	}
	if t.Failed() {
		t.Log("incomplete deployment receipt retained for diagnosis")
	}
}

func persistDeploymentReceipt(path string, body []byte) (err error) {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("open deployment receipt directory %q: %w", dir, err)
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close deployment receipt directory %q: %w", dir, closeErr))
		}
	}()
	file, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create new deployment receipt %q without replacing earlier evidence: %w", path, err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close deployment receipt %q: %w", path, closeErr))
		}
	}()
	if _, writeErr := file.Write(body); writeErr != nil {
		return fmt.Errorf("persist deployment receipt %q: %w", path, writeErr)
	}
	info, err := file.Stat()
	if err != nil {
		return fmt.Errorf("stat deployment receipt %q: %w", path, err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		return fmt.Errorf("deployment receipt %q has permissions %04o; want 0600", path, mode)
	}
	return nil
}

func TestPersistDeploymentReceiptKeepsEarlierEvidence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipt.json")
	const evidence = "{\"Complete\":true}\n"
	if err := persistDeploymentReceipt(path, []byte(evidence)); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "other.json")
	if err := os.Symlink("receipt.json", link); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{path, link} {
		if err := persistDeploymentReceipt(target, []byte("replacement")); !errors.Is(err, os.ErrExist) {
			t.Errorf("replacing %q: got %v, want file-exists error", target, err)
		}
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := root.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	body, err := root.ReadFile("receipt.json")
	if err != nil || string(body) != evidence {
		t.Fatalf("earlier evidence changed: %q, %v", body, err)
	}
}

func deploymentRace(t *testing.T) bool {
	t.Helper()
	race := deploymentRaceEnabled(t)
	if fmt.Sprint(race) != os.Getenv("ADBIND_QUERY_DEPLOYMENT_RACE") {
		t.Fatal("deployment candidate is not the promised race mode")
	}
	return race
}

func deploymentRaceEnabled(t *testing.T) bool {
	t.Helper()
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("deployment candidate has no build information")
	}
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			return setting.Value == "true"
		}
	}
	return false
}

func deploymentExpectUser(t *testing.T, result deploymentNSSResult, name, gecos string, uid, gid uint32) {
	t.Helper()
	if !result.Found || result.Error != 0 || result.Name != name || result.Gecos != gecos || result.UID != uid || result.GID != gid {
		t.Fatal("unexpected libc identity", result, name, gecos, uid)
	}
}

func deploymentExpectGroup(t *testing.T, result deploymentNSSResult, name string, members []string) {
	t.Helper()
	if !result.Found || result.Error != 0 || result.Name != name || result.GID != 21002 ||
		!reflect.DeepEqual(result.Members, members) {
		t.Fatal("unexpected libc group", result, name, members)
	}
}
