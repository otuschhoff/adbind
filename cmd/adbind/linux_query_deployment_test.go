//go:build linux

package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	binary := filepath.Join(t.TempDir(), "deployment.test")
	args := []string{"test", "-c", "-o", binary}
	cgo := "0"
	if race {
		args = append(args, "-race")
		cgo = "1"
	}
	build := exec.CommandContext(t.Context(), "go", append(args, ".")...)
	build.Env = append(os.Environ(), "CGO_ENABLED="+cgo)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build deployment candidate: %v\n%s", err, output)
	}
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
			var mounts []string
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
				mounts = append(mounts, "--mount", "type=bind,src="+root+",dst="+extension.destination+",readonly",
					"--mount", "type=bind,src="+pin+",dst=/"+extension.kind+"-profile.json,readonly")
			}
			t.Cleanup(func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				command := exec.CommandContext(ctx, "sudo", "-n", "docker", "rm", "--force", name)
				output, commandCombinedOutputErr := command.CombinedOutput()
				if commandCombinedOutputErr != nil && strings.TrimSpace(string(output)) != "Error response from daemon: No such container: "+name {
					t.Errorf("remove owned deployment container %s: %v\n%s", name, commandCombinedOutputErr, output)
				}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			dockerArgs := []string{
				"-n", "docker", "run", "--rm", "--pull=never",
				"--name", name, "--network=none", "--cap-drop=ALL", "--cap-add=SETUID", "--cap-add=SETGID", "--cap-add=CHOWN", "--cap-add=KILL",
				"--cap-add=DAC_OVERRIDE", "--cap-add=FOWNER",
				"--security-opt=no-new-privileges", "--pids-limit=128", "--memory=512m", "--cpus=2",
				"--tmpfs", "/run:mode=755", "--tmpfs", "/tmp:mode=1777", "--tmpfs", "/work:exec,mode=755",
				"--env", "GOMAXPROCS=2",
				"--env", "ADBIND_QUERY_DEPLOYMENT_PROFILE=" + profile.ID(), "--env", fmt.Sprintf("ADBIND_QUERY_DEPLOYMENT_RACE=%t", race),
				"--mount", "type=bind,src=" + binary + ",dst=/candidate,readonly",
				"--mount", "type=bind,src=" + contract + ",dst=/deployment-contract.json,readonly",
				"--mount", "type=bind,src=" + frozen + ",dst=/deployment-profile.json,readonly",
				"--mount", "type=bind,src=" + source + ",dst=/deployment-client.c,readonly",
				"--entrypoint=/candidate",
			}
			dockerArgs = append(dockerArgs, mounts...)
			dockerArgs = append(dockerArgs, image, "-test.run=^TestLinuxQueryDeploymentContainer$", "-test.v", "-test.timeout=110s")
			command := exec.CommandContext(ctx, "sudo", dockerArgs...)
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
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("deployment candidate has no build information")
	}
	race := false
	for _, setting := range info.Settings {
		if setting.Key == "-race" {
			race = setting.Value == "true"
		}
	}
	if fmt.Sprint(race) != os.Getenv("ADBIND_QUERY_DEPLOYMENT_RACE") {
		t.Fatal("deployment candidate is not the promised race mode")
	}
	return race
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
