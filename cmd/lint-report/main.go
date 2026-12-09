// Command lint-report validates a complete golangci-lint inventory before
// printing counts for the configured report-only analyzers.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

const usageExitCode = 2

var errUsage = errors.New("invalid arguments")

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, errUsage) {
			os.Exit(usageExitCode)
		}
		os.Exit(1)
	}
}

func run(args []string, out io.Writer) error {
	flags := flag.NewFlagSet("lint-report", flag.ContinueOnError)
	flags.SetOutput(out)
	configPath := flags.String("config", ".golangci-report.yml", "Analyzer configuration")
	reportPath := flags.String("report", "", "Complete golangci-lint JSON report")
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return flag.ErrHelp
		}
		return fmt.Errorf("%w: %w", errUsage, err)
	}
	if flags.NArg() != 0 || *reportPath == "" {
		return fmt.Errorf("%w: a report path and no positional arguments are required", errUsage)
	}
	body, err := os.ReadFile(*configPath)
	if err != nil {
		return fmt.Errorf("read analyzer configuration: %w", err)
	}
	var config struct {
		Linters struct {
			Default string
			Enable  []string
		}
	}
	if decodeErr := yaml.Unmarshal(body, &config); decodeErr != nil {
		return fmt.Errorf("decode analyzer configuration: %w", decodeErr)
	}
	if config.Linters.Default != "none" || len(config.Linters.Enable) == 0 {
		return errors.New("report configuration must explicitly select analyzers")
	}
	body, err = os.ReadFile(*reportPath)
	if err != nil {
		return fmt.Errorf("read analyzer report: %w", err)
	}
	counts, err := validateReport(body, config.Linters.Enable)
	if err != nil {
		return fmt.Errorf("invalid analyzer report %s: %w", *reportPath, err)
	}
	var summary strings.Builder
	fmt.Fprintf(&summary, "Validated report-only inventory: %s\n", *reportPath)
	for _, name := range config.Linters.Enable {
		fmt.Fprintf(&summary, "%s: %d\n", name, counts[name])
	}
	text := summary.String()
	n, writeErr := io.WriteString(out, text)
	if writeErr != nil {
		return fmt.Errorf("write analyzer inventory: %w", writeErr)
	}
	if n != len(text) {
		return fmt.Errorf("write analyzer inventory: %w", io.ErrShortWrite)
	}
	return nil
}

func validateReport(body []byte, expected []string) (map[string]int, error) {
	var report struct {
		Issues *[]struct {
			FromLinter string
			Text       string
		}
		Report *struct {
			Error    string
			Warnings []struct{ Text string }
			Linters  []struct {
				Name    string
				Enabled bool
			}
		}
	}
	if err := json.Unmarshal(body, &report); err != nil {
		return nil, fmt.Errorf("decode JSON: %w", err)
	}
	if report.Issues == nil || report.Report == nil {
		return nil, errors.New("missing complete issues/report envelope")
	}
	if report.Report.Error != "" {
		return nil, fmt.Errorf("analyzer error: %s", report.Report.Error)
	}
	if len(report.Report.Warnings) != 0 {
		return nil, fmt.Errorf("analyzer warning prevents a complete inventory: %s", report.Report.Warnings[0].Text)
	}
	enabled := make(map[string]bool)
	for _, linter := range report.Report.Linters {
		enabled[linter.Name] = linter.Enabled
	}
	counts := make(map[string]int, len(expected))
	for _, name := range expected {
		if !enabled[name] {
			return nil, fmt.Errorf("requested analyzer %s was not enabled", name)
		}
		counts[name] = 0
	}
	for _, issue := range *report.Issues {
		// golangci-lint reports typecheck failures as issues even with --issues-exit-code=0.
		if _, selected := counts[issue.FromLinter]; !selected {
			return nil, fmt.Errorf("non-report analyzer %q reported a loading/typechecking failure", issue.FromLinter)
		}
		if isNilAwayFailure(issue.FromLinter, issue.Text) {
			return nil, fmt.Errorf("NilAway internal failure: %s", issue.Text)
		}
		counts[issue.FromLinter]++
	}
	return counts, nil
}

// NilAway converts internal errors and recovered panics into ordinary diagnostics.
func isNilAwayFailure(analyzer, diagnostic string) bool {
	return analyzer == "nilaway" &&
		(strings.HasPrefix(diagnostic, "INTERNAL ERROR") || strings.HasPrefix(diagnostic, "INTERNAL PANIC"))
}
