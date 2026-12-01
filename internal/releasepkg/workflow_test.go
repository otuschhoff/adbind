package releasepkg

import (
	"bytes"
	"errors"
	"fmt"
	"go/version"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type workflowStep struct {
	Name            string            `yaml:"name"`
	ID              string            `yaml:"id"`
	Uses            string            `yaml:"uses"`
	Run             string            `yaml:"run"`
	With            map[string]string `yaml:"with"`
	If              string            `yaml:"if"`
	ContinueOnError bool              `yaml:"continue-on-error"`
}

type releaseWorkflow struct {
	Jobs map[string]struct {
		RunsOn         yaml.Node      `yaml:"runs-on"`
		Steps          []workflowStep `yaml:"steps"`
		TimeoutMinutes int            `yaml:"timeout-minutes"`
	} `yaml:"jobs"`
}

func TestHostedLinuxRunnerPin(t *testing.T) {
	for _, check := range []struct{ file, job string }{
		{"check.yml", "check"}, {"release.yml", "build"}, {"sdk.yml", "sdk"},
	} {
		t.Run(check.file+"/"+check.job, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", check.file))
			if err != nil {
				t.Fatal(err)
			}
			var workflow releaseWorkflow
			if err := yaml.Unmarshal(body, &workflow); err != nil {
				t.Fatal(err)
			}
			runner := workflow.Jobs[check.job].RunsOn
			if runner.Kind != yaml.ScalarNode || runner.Value != "ubuntu-26.04" {
				t.Fatal("hosted Linux job must pin ubuntu-26.04")
			}
		})
	}
}

func TestOfflineConsumerPrerequisites(t *testing.T) {
	for _, check := range []struct{ file, job string }{
		{"check.yml", "check"}, {"check.yml", "windows-offline"}, {"release.yml", "build"}, {"sdk.yml", "sdk"},
	} {
		t.Run(check.file+"/"+check.job, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", check.file))
			if err != nil {
				t.Fatal(err)
			}
			var workflow releaseWorkflow
			if err := yaml.Unmarshal(body, &workflow); err != nil {
				t.Fatal(err)
			}
			prepared := false
			for _, step := range workflow.Jobs[check.job].Steps {
				if strings.Contains(step.Run, "GOPROXY=off") || strings.Contains(step.Run, `$env:GOPROXY = "off"`) {
					if !prepared {
						t.Fatal("offline consumer gate lacks explicit online SDK archive prerequisites")
					}
					break
				}
				prepared = prepared || strings.Contains(step.Run, "make ") && strings.Contains(step.Run, "sdk-archive-prerequisites")
				prepared = prepared || strings.Contains(step.Run, `$env:ADBIND_LIBRARY_ARCHIVE_PREPARE = "1"`) &&
					strings.Contains(step.Run, "go test ./internal/librarycontract -run '^TestSDKArchivePrerequisites$'")
			}
			if !prepared {
				t.Fatal("missing SDK archive prerequisite preparation")
			}
		})
	}
}

func TestCanonicalCheckoutAttributes(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".gitattributes"))
	if err != nil {
		t.Fatal(err)
	}

	for _, rule := range []string{"* text=auto eol=lf", "*.syso binary"} {
		if !slices.Contains(strings.Split(string(body), "\n"), rule) {
			t.Fatal("missing canonical checkout rule", rule)
		}
	}
}

func TestWindowsStaticcheckExecutablePin(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "check.yml"))
	if err != nil {
		t.Fatal(err)
	}

	var workflow releaseWorkflow
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		t.Fatal(err)
	}
	var checked bool
	for _, step := range workflow.Jobs["windows-offline"].Steps {
		if strings.Contains(step.Run, "$version = & $staticcheck -version") {
			checked = strings.Contains(step.Run, `$version -ne "staticcheck.exe 2026.2.2 (0.8.2)"`)
		}
	}
	if !checked {
		t.Fatal("Windows Staticcheck pin must include its executable basename and exact release")
	}
}

func TestReleaseCandidateQualificationBudget(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		t.Fatal(err)
	}
	if workflow.Jobs["build"].TimeoutMinutes != 45 {
		t.Fatal("release budget must accommodate full offline qualification and delivery")
	}
}

func TestWindowsRepeatedRaceBudgetPerIteration(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "check.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		t.Fatal(err)
	}
	if workflow.Jobs["windows-offline"].TimeoutMinutes != 60 || workflow.Jobs["check"].TimeoutMinutes != 60 {
		t.Fatal("complete Linux/native qualification job budgets lost")
	}
	if !slices.ContainsFunc(workflow.Jobs["check"].Steps, func(step workflowStep) bool {
		return strings.TrimSpace(step.Run) == "GOPROXY=off make check-core" && !step.ContinueOnError && step.If == ""
	}) {
		t.Fatal("Linux job must run the blocking offline gate without duplicating the analyzer report matrix")
	}
	checked := 0
	for _, step := range workflow.Jobs["windows-offline"].Steps {
		if step.Name != "Native repeated race and shuffle" {
			continue
		}
		for _, line := range strings.Split(step.Run, "\n") {
			if !strings.Contains(line, " test -race ") {
				continue
			}
			if strings.Contains(line, "-count=2 -timeout=240s") || strings.Contains(line, "-count=3 -timeout=360s") {
				checked++
			} else {
				t.Fatal("native repeated race lost bounded per-iteration package budget", line)
			}
		}
	}
	if checked != 6 {
		t.Fatal("native root/SDK repeat controls missing", checked)
	}
}

func TestOfflineWorkflowTidyPreparation(t *testing.T) {
	for _, test := range []struct {
		file, job string
		sdk       bool
	}{
		{"check.yml", "check", true},
		{"check.yml", "windows-offline", true},
		{"sdk.yml", "sdk", true},
		{"release.yml", "build", true},
		{"query-qualification.yml", "qualify", false},
	} {
		t.Run(test.file+"/"+test.job, func(t *testing.T) {
			body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", test.file))
			if err != nil {
				t.Fatal(err)
			}
			if checkErr := checkOfflineTidyPreparation(body, test.job, test.sdk); checkErr != nil {
				t.Fatal(checkErr)
			}
			var workflow releaseWorkflow
			if unmarshalErr := yaml.Unmarshal(body, &workflow); unmarshalErr != nil {
				t.Fatal(unmarshalErr)
			}
			job := workflow.Jobs[test.job]
			for i, step := range job.Steps {
				if strings.Contains(step.Run, "GOPROXY") {
					break
				}
				job.Steps[i].Run = strings.ReplaceAll(step.Run, "go mod tidy -diff", "echo omitted-network-root-tidy")
				job.Steps[i].Run = strings.ReplaceAll(job.Steps[i].Run, "go -C ad mod tidy -diff", "echo omitted-network-sdk-tidy")
			}
			workflow.Jobs[test.job] = job
			offlineOnly, err := yaml.Marshal(workflow)
			if err != nil {
				t.Fatal(err)
			}
			if checkOfflineTidyPreparation(offlineOnly, test.job, test.sdk) == nil {
				t.Fatal("offline-only tidy accepted as network preparation")
			}
			commands := []string{"go mod tidy -diff"}
			if test.sdk {
				commands = append(commands, "go -C ad mod tidy -diff")
			}
			for _, command := range commands {
				mutated := strings.ReplaceAll(string(body), command, "echo omitted-tidy")
				if checkOfflineTidyPreparation([]byte(mutated), test.job, test.sdk) == nil {
					t.Fatal("missing network tidy preparation accepted", command)
				}
				mutated = strings.ReplaceAll(string(body), command, strings.Replace(command, "tidy -diff", "download all", 1))
				if checkOfflineTidyPreparation([]byte(mutated), test.job, test.sdk) == nil {
					t.Fatal("checksum-mutating full-graph download accepted as tidy preparation", command)
				}
			}
		})
	}
}

func checkOfflineTidyPreparation(body []byte, name string, sdk bool) error {
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		return err
	}
	job, ok := workflow.Jobs[name]
	if !ok {
		return fmt.Errorf("missing workflow job %s", name)
	}
	rootReady, sdkReady := false, !sdk
	for _, step := range job.Steps {
		offline := strings.Contains(step.Run, "GOPROXY=off") || strings.Contains(step.Run, `$env:GOPROXY = "off"`)
		if offline {
			if !rootReady || !sdkReady {
				return fmt.Errorf("job %s must prepare root and required SDK tidy closures before offline work", name)
			}
			return nil
		}
		for _, line := range strings.Split(step.Run, "\n") {
			switch strings.TrimSpace(line) {
			case "go mod tidy -diff":
				rootReady = true
			case "go -C ad mod tidy -diff":
				sdkReady = true
			}
		}
	}
	return fmt.Errorf("job %s has no offline gate", name)
}

func TestReleaseWorkflowDeliversAllTargets(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkReleaseWorkflow(body); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ old, replacement string }{
		{"name: adbind-linux-arm64", "name: omitted-arm64"},
		{"${{ steps.delivery.outputs.all }}", "dist/SHA256SUMS"},
		{"${{ steps.delivery.outputs.linux-amd64 }}", "dist/*-linux-amd64.zip"},
		{"-verify-delivery", "-validate-version"},
		{"GOPROXY=off make check", "make check"},
		{"make tools", "echo skipped-tools"},
		{"if-no-files-found: error", "if-no-files-found: warn"},
		{"github.event.repository.private && github.event.repository.owner.type == 'User'", "github.event.repository.private"},
		{"${{ !(github.event.repository.private && github.event.repository.owner.type == 'User') }}", "${{ false }}"},
		{"echo 'suffix=-unattested'", "echo 'suffix='"},
		{"::warning::", "::notice::"},
	} {
		mutated := strings.Replace(string(body), test.old, test.replacement, 1)
		if mutated == string(body) || checkReleaseWorkflow([]byte(mutated)) == nil {
			t.Fatal("release workflow regression not detected", test.old)
		}
	}
}

func checkReleaseWorkflow(body []byte) error {
	const unavailable = "${{ github.event.repository.private && github.event.repository.owner.type == 'User' }}"
	const available = "${{ !(github.event.repository.private && github.event.repository.owner.type == 'User') }}"
	const suffix = "${{ steps.unattested.outputs.suffix }}"
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		return err
	}
	uploads := make(map[string]string)
	tools, check, build, delivery, policy, attest := -1, -1, -1, -1, -1, -1
	for index, step := range workflow.Jobs["build"].Steps {
		if strings.Contains(step.Run, "make tools") {
			tools = index
		}
		if strings.Contains(step.Run, "GOPROXY=off make check") {
			check = index
		}
		if step.Run == "make release" {
			build = index
		}
		if step.ID == "delivery" {
			delivery = index
			for _, required := range []string{
				`go run ./cmd/release-package -verify-delivery -version "$RELEASE_VERSION"`,
				"all<<ADBIND_RELEASE_PATHS",
				`go run ./cmd/release-package -delivery-files -version "$RELEASE_VERSION"`,
				"for target in linux-amd64 linux-arm64 windows-amd64; do",
				`echo "$target<<ADBIND_RELEASE_PATHS"`,
				`go run ./cmd/release-package -delivery-files -target "$target" -version "$RELEASE_VERSION"`,
				`>> "$GITHUB_OUTPUT"`,
			} {
				if !strings.Contains(step.Run, required) {
					return fmt.Errorf("delivery script is missing %s", required)
				}
			}
		}
		if step.ID == "unattested" {
			if policy >= 0 || step.If != unavailable {
				return fmt.Errorf("unattested policy must target only unsupported user-owned private repositories")
			}
			for _, required := range []string{"::warning::", "UNATTESTED", "do not replace cryptographic provenance", `>> "$GITHUB_STEP_SUMMARY"`, `echo 'suffix=-unattested' >> "$GITHUB_OUTPUT"`} {
				if !strings.Contains(step.Run, required) {
					return fmt.Errorf("unattested candidate disclosure is missing %s", required)
				}
			}
			policy = index
		}
		if strings.HasPrefix(step.Uses, "actions/attest-build-provenance@") {
			if attest >= 0 || step.If != available || step.With["subject-path"] != "${{ steps.delivery.outputs.all }}" {
				return fmt.Errorf("provenance must directly cover the complete exact delivery set")
			}
			attest = index
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			if attest < 0 || step.With["if-no-files-found"] != "error" || uploads[step.With["name"]] != "" {
				return fmt.Errorf("uploads must follow provenance, reject missing files and have unique groups")
			}
			uploads[step.With["name"]] = step.With["path"]
		}
		if step.If != "" && step.ID != "unattested" && !strings.HasPrefix(step.Uses, "actions/attest-build-provenance@") || step.ContinueOnError {
			return fmt.Errorf("release steps must not bypass failed prerequisites")
		}
	}
	if tools < 0 || check <= tools || build <= check || delivery <= build || policy <= delivery || attest <= policy {
		return fmt.Errorf("tools, offline gates, build, complete validation and provenance must run in order")
	}
	for _, target := range []string{"linux-amd64", "linux-arm64", "windows-amd64"} {
		if uploads["adbind-"+target+suffix] != "${{ steps.delivery.outputs."+target+" }}" {
			return fmt.Errorf("required delivery group %s is not uploaded from the exact plan", target)
		}
	}
	if len(uploads) != len(deliveryTargets()) {
		return fmt.Errorf("unexpected publication groups")
	}
	return nil
}

func TestMaintainedToolchainConsistency(t *testing.T) {
	root := openReleaseFixtureRoot(t, filepath.Join("..", ".."))
	makefile, err := root.ReadFile("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	pin := regexp.MustCompile(`(?m)^GO := env -u GOROOT GOTOOLCHAIN=(go[0-9]+\.[0-9]+\.[0-9]+) go$`).FindSubmatch(makefile)
	if len(pin) != 2 {
		t.Fatal("Makefile must pin an explicit patch toolchain")
	}
	module, err := root.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	minimum := regexp.MustCompile(`(?m)^go ([0-9.]+)$`).FindSubmatch(module)
	if len(minimum) != 2 || !version.IsValid("go"+string(minimum[1])) ||
		version.Compare("go"+string(minimum[1]), string(pin[1])) > 0 {
		t.Fatal("module minimum exceeds or does not identify the selected toolchain")
	}
	paths, err := fs.Glob(root.FS(), ".github/workflows/*.yml")
	if err != nil || len(paths) == 0 {
		t.Fatal("missing maintained workflows", err)
	}
	for _, path := range paths {
		body, err := root.ReadFile(filepath.FromSlash(path))
		if err != nil {
			t.Fatal(err)
		}
		if err := checkWorkflowToolchain(body, string(pin[1])); err != nil {
			t.Fatal(path, err)
		}
	}
	for _, body := range []string{
		"jobs:\n  test:\n    steps:\n      - uses: actions/setup-go@commit\n        with:\n          go-version: '1.26.8'\n",
		"jobs:\n  test:\n    steps:\n      - run: GOTOOLCHAIN=go1.26.8 go test ./...\n",
	} {
		if checkWorkflowToolchain([]byte(body), string(pin[1])) == nil {
			t.Fatal("drifting setup/subprocess toolchain accepted")
		}
	}
}

func checkWorkflowToolchain(body []byte, pin string) error {
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		return err
	}
	setup := 0
	for _, job := range workflow.Jobs {
		for _, step := range job.Steps {
			if strings.HasPrefix(step.Uses, "actions/setup-go@") {
				setup++
				if "go"+step.With["go-version"] != pin {
					return fmt.Errorf("setup-go drifts from %s", pin)
				}
			}
		}
	}
	for _, match := range regexp.MustCompile(`GOTOOLCHAIN[=:]\s*['"]?([a-zA-Z0-9.+-]+)`).FindAllSubmatch(body, -1) {
		if !slices.Contains([]string{pin, "local"}, string(match[1])) {
			return fmt.Errorf("subprocess toolchain drifts from %s", pin)
		}
	}
	if setup == 0 {
		return fmt.Errorf("workflow does not select the maintained toolchain")
	}
	return nil
}

func TestProductionWorkflowPublication(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the candidate publication shell runs on Ubuntu")
	}
	input := os.Getenv("ADBIND_RELEASE_TEST_DELIVERY_DIR")
	if input == "" {
		t.Skip("explicit fresh complete release fixture not supplied")
	}
	source, err := filepath.Abs(os.Getenv("ADBIND_RELEASE_TEST_SOURCE_DIR"))
	if err != nil {
		t.Fatal(err)
	}
	input, err = filepath.Abs(input)
	if err != nil || input != filepath.Join(source, "dist") {
		t.Fatal("workflow fixture must be the explicit fresh checkout's dist directory", err)
	}
	version := os.Getenv("ADBIND_RELEASE_TEST_VERSION")
	script := workflowDeliveryScript(t, source)
	run := func(t *testing.T) ([]byte, error) {
		t.Helper()
		dir := t.TempDir()
		outputRoot := openReleaseFixtureRoot(t, dir)
		outputPath := filepath.Join(dir, "github-output")
		command := exec.CommandContext(t.Context(), "bash", "-e", "-o", "pipefail", "-s")
		command.Stdin = strings.NewReader(script)
		command.Dir = source
		command.Env = append(os.Environ(), "RELEASE_VERSION="+version, "GITHUB_OUTPUT="+outputPath)
		diagnostic, runErr := command.CombinedOutput()
		output, readErr := outputRoot.ReadFile("github-output")
		if readErr != nil && !os.IsNotExist(readErr) {
			t.Fatal(readErr)
		}
		if runErr != nil {
			return output, fmt.Errorf("%w: %s", runErr, diagnostic)
		}
		return output, nil
	}
	output, runErr := run(t)
	if runErr != nil {
		t.Fatal(runErr)
	}
	var want bytes.Buffer
	for _, target := range []string{"", "linux-amd64", "linux-arm64", "windows-amd64"} {
		key := target
		if key == "" {
			key = "all"
		}
		fmt.Fprintf(&want, "%s<<ADBIND_RELEASE_PATHS\n", key)
		names, groupFilesErr := DeliveryFiles(version, target)
		if groupFilesErr != nil {
			t.Fatal(groupFilesErr)
		}
		for _, name := range names {
			fmt.Fprintf(&want, "dist/%s\n", name)
		}
		fmt.Fprintln(&want, "ADBIND_RELEASE_PATHS")
	}
	if !bytes.Equal(output, want.Bytes()) {
		t.Fatalf("actual workflow did not publish the exact complete/group path outputs:\n%s", output)
	}
	names, deliveryFilesErr := DeliveryFiles(version, "")
	if deliveryFilesErr != nil {
		t.Fatal(deliveryFilesErr)
	}
	for _, name := range names {
		t.Run("missing/"+name, func(t *testing.T) {
			root := openReleaseFixtureRoot(t, input)
			if err := root.Rename(name, name+".held"); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := root.Rename(name+".held", name); err != nil {
					t.Error(err)
				}
			}()
			output, runErr := run(t)
			if runErr == nil || len(output) != 0 || !strings.Contains(runErr.Error(), name) {
				t.Fatal("incomplete workflow emitted publication paths or lost the missing filename", name, runErr, string(output))
			}
		})
	}
}

func workflowDeliveryScript(t *testing.T, source string) string {
	t.Helper()
	root := openReleaseFixtureRoot(t, source)
	body, err := root.ReadFile(filepath.Join(".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		t.Fatal(err)
	}
	for _, step := range workflow.Jobs["build"].Steps {
		if step.ID == "delivery" {
			return step.Run
		}
	}
	t.Fatal("missing actual publication script")
	return ""
}

func TestWorkflowStopsOnPathSelectionFailure(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the candidate publication shell runs on Ubuntu")
	}
	script := workflowDeliveryScript(t, filepath.Join("..", ".."))
	dir := t.TempDir()
	stub := `#!/bin/sh
case "$*" in
  *-verify-delivery*) exit 0 ;;
  *-delivery-files*)
    target=all
    while [ "$#" -gt 0 ]; do
      if [ "$1" = -target ]; then shift; target=$1; fi
      shift
    done
    test "$target" != "$FAIL_TARGET" || exit 7
    printf 'dist/synthetic\n'
    ;;
  *) exit 90 ;;
esac
`
	root := openReleaseFixtureRoot(t, dir)
	if err := root.WriteFile("go", []byte(stub), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.Chmod("go", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"all", "linux-amd64", "linux-arm64", "windows-amd64"} {
		command := exec.CommandContext(t.Context(), "bash", "-e", "-o", "pipefail", "-s")
		command.Stdin = strings.NewReader(script)
		command.Dir = dir
		command.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"),
			"RELEASE_VERSION=dev", "GITHUB_OUTPUT="+filepath.Join(dir, "output-"+target), "FAIL_TARGET="+target)
		output, err := command.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 7 {
			t.Fatalf("publication shell lost %s path selection failure: %v %s", target, err, output)
		}
	}
}
