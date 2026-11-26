package releasepkg

import (
	"fmt"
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

func queryWorkflow(t *testing.T) []byte {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "query-qualification.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func checkQueryWorkflow(body []byte) error {
	actionPin := regexp.MustCompile(`^actions/[a-z-]+@[0-9a-f]{40}$`)
	var workflow struct {
		On          map[string]any
		Permissions map[string]string
		Concurrency struct {
			Group  string
			Cancel bool `yaml:"cancel-in-progress"`
		}
		Jobs map[string]struct {
			Environment string
			RunsOn      []string `yaml:"runs-on"`
			Timeout     int      `yaml:"timeout-minutes"`
			Env         map[string]string
			Steps       []workflowStep
		}
	}
	if err := yaml.Unmarshal(body, &workflow); err != nil {
		return err
	}
	if _, manual := workflow.On["workflow_dispatch"]; !manual || len(workflow.On) != 1 ||
		len(workflow.Permissions) != 1 || workflow.Permissions["contents"] != "read" ||
		workflow.Concurrency.Group != "linux-query-fixtures" || workflow.Concurrency.Cancel || len(workflow.Jobs) != 1 {
		return fmt.Errorf("fixture qualification must be manual, readonly and serialized without cancellation")
	}
	job := workflow.Jobs["qualify"]
	if job.Environment != "linux-query-fixtures" || job.Timeout != 30 ||
		!slices.Equal(job.RunsOn, []string{"self-hosted", "linux", "x64", "adbind-query-fixtures"}) ||
		job.Env["ADBIND_NSLCD_CLIENT_INVENTORY"] != "${{ vars.ADBIND_NSLCD_CLIENT_INVENTORY }}" ||
		job.Env["ADBIND_USERDB_CLIENT_INVENTORY"] != "${{ vars.ADBIND_USERDB_CLIENT_INVENTORY }}" {
		return fmt.Errorf("fixture job must use the protected dedicated runner and explicit inventories")
	}
	fixtures, qualify, upload := -1, -1, -1
	for index, step := range job.Steps {
		if step.If != "" || step.ContinueOnError {
			return fmt.Errorf("fixture qualification cannot bypass failures")
		}
		if step.ID == "fixtures" {
			fixtures = index
			for _, required := range []string{
				"linux/amd64", "${ADBIND_NSLCD_CLIENT_INVENTORY:?", "${ADBIND_USERDB_CLIENT_INVENTORY:?",
				`test -f "$ADBIND_NSLCD_CLIENT_INVENTORY"`, `test -f "$ADBIND_USERDB_CLIENT_INVENTORY"`,
				"sudo -n docker info", "GOPROXY=off go run ./cmd/release-package -verify-query-support",
			} {
				if !strings.Contains(step.Run, required) {
					return fmt.Errorf("missing strict fixture prerequisite %s", required)
				}
			}
		}
		if step.ID == "qualify" {
			qualify = index
			for _, required := range []string{
				"export GOPROXY=off", `mkdir -m 700 "$output"`, "make query-bench",
				"ADBIND_QUERY_REHEARSAL_RACE=0 make query-deployment", "for pass in 1 2 3; do",
				"ADBIND_QUERY_REHEARSAL_RACE=1 make query-deployment", `"$output/race-$pass.json"`, `>> "$GITHUB_OUTPUT"`,
			} {
				if !strings.Contains(step.Run, required) {
					return fmt.Errorf("missing required qualification command %s", required)
				}
			}
		}
		if strings.HasPrefix(step.Uses, "actions/upload-artifact@") {
			upload = index
			if step.With["path"] != "${{ steps.qualify.outputs.evidence }}" || step.With["if-no-files-found"] != "error" {
				return fmt.Errorf("qualification must upload only its exact complete evidence directory")
			}
		}
		if step.Uses != "" && !actionPin.MatchString(step.Uses) {
			return fmt.Errorf("fixture workflow action must be immutably pinned")
		}
	}
	if fixtures < 0 || qualify <= fixtures || upload <= qualify {
		return fmt.Errorf("fixture preconditions, qualification and upload must run in order")
	}
	return nil
}

func TestQueryWorkflowContract(t *testing.T) {
	body := queryWorkflow(t)
	if err := checkQueryWorkflow(body); err != nil {
		t.Fatal(err)
	}
	for _, mutation := range [][2]string{
		{"workflow_dispatch:", "pull_request:"},
		{"environment: linux-query-fixtures", "environment: unprotected"},
		{"adbind-query-fixtures]", "generic-runner]"},
		{"cancel-in-progress: false", "cancel-in-progress: true"},
		{"contents: read", "contents: write"},
		{"for pass in 1 2 3; do", "for pass in 1; do"},
		{"ADBIND_QUERY_REHEARSAL_RACE=1", "ADBIND_QUERY_REHEARSAL_RACE=0"},
		{"if-no-files-found: error", "if-no-files-found: warn"},
		{"sudo -n docker info", "echo skipped-docker"},
	} {
		invalid := strings.Replace(string(body), mutation[0], mutation[1], 1)
		if invalid == string(body) || checkQueryWorkflow([]byte(invalid)) == nil {
			t.Fatal("qualification workflow regression accepted", mutation[0])
		}
	}
}

func TestProductionQueryWorkflowCommands(t *testing.T) {
	if os.Getenv("ADBIND_QUERY_WORKFLOW_TEST") != "1" {
		t.Skip("requires dedicated restored original-client Docker fixtures")
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Fatal("original-client workflow requires Linux amd64")
	}
	for _, name := range []string{"RUNNER_TEMP", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_OUTPUT"} {
		if os.Getenv(name) == "" {
			t.Fatal("exact workflow reproduction requires explicit evidence environment", name)
		}
	}
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(queryWorkflow(t), &workflow); err != nil {
		t.Fatal(err)
	}
	for _, step := range workflow.Jobs["qualify"].Steps {
		if step.ID != "fixtures" && step.ID != "qualify" {
			continue
		}
		command := exec.Command("bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-s")
		command.Stdin = strings.NewReader(step.Run)
		command.Dir = filepath.Join("..", "..")
		command.Stdout, command.Stderr = os.Stdout, os.Stderr
		if err := command.Run(); err != nil {
			t.Fatal("exact qualification workflow command failed", step.ID, err)
		}
	}
}

func TestQueryWorkflowRefusesMissingInventories(t *testing.T) {
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" {
		t.Skip("Linux fixture-runner preconditions")
	}
	var workflow releaseWorkflow
	if err := yaml.Unmarshal(queryWorkflow(t), &workflow); err != nil {
		t.Fatal(err)
	}
	for _, step := range workflow.Jobs["qualify"].Steps {
		if step.ID != "fixtures" {
			continue
		}
		for _, name := range []string{"ADBIND_NSLCD_CLIENT_INVENTORY", "ADBIND_USERDB_CLIENT_INVENTORY"} {
			command := exec.Command("bash", "--noprofile", "--norc", "-e", "-o", "pipefail", "-s")
			command.Stdin = strings.NewReader(step.Run)
			command.Dir = filepath.Join("..", "..")
			command.Env = append(os.Environ(),
				"ADBIND_NSLCD_CLIENT_INVENTORY="+t.TempDir(),
				"ADBIND_USERDB_CLIENT_INVENTORY="+t.TempDir(), name+"=")
			output, err := command.CombinedOutput()
			if err == nil || !strings.Contains(string(output), name) {
				t.Fatal("missing inventory did not fail explicitly before container execution", name, err, string(output))
			}
		}
	}
}
