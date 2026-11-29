package windowsinstall

import (
	"context"
	"os/exec"
	"slices"
	"testing"

	"github.com/otuschhoff/adbind/internal/winfixture"
)

type serviceCommandFixture struct {
	control, name, unrelated, config, binary, keytab, principal string
}

func (f serviceCommandFixture) command(ctx context.Context, t *testing.T, args []string) *exec.Cmd {
	t.Helper()
	if !f.allows(args) {
		t.Fatal("unexpected qualification service command or operands")
	}
	if err := winfixture.Executable(f.control, "adctl"); err != nil {
		t.Fatal(err)
	}
	if args[0] == "enable" {
		for _, path := range []string{f.config, f.keytab} {
			if err := winfixture.LocalPath(path); err != nil {
				t.Fatal(err)
			}
		}
		if err := winfixture.Executable(f.binary, "adbind"); err != nil {
			t.Fatal(err)
		}
	}
	// #nosec G204 -- Only the approved local adctl build and exact qualification command forms and values above.
	return exec.CommandContext(ctx, f.control, append([]string{"service"}, args...)...)
}

func (f serviceCommandFixture) allows(args []string) bool {
	if len(args) < 4 || args[1] != "--name" {
		return false
	}
	op, name, opts := args[0], args[2], args[3:]
	if f.unrelated != "" && name == f.unrelated {
		// The separate SCM ownership fixture may only receive the four negative probes.
		return (op == "show" || op == "status" || op == "disable" || op == "restart") &&
			slices.Equal(opts, []string{"--json"})
	}
	if name == "" || name != f.name {
		return false
	}
	switch op {
	case "enable":
		want := []string{"--config", f.config, "--binary", f.binary, "--keytab", f.keytab}
		if f.principal != "" {
			want = append(want, "--principal", f.principal)
		}
		return slices.Equal(opts, append(want, "--require-ready", "--json"))
	case "show", "disable":
		return slices.Equal(opts, []string{"--json"})
	case "status":
		return slices.Equal(opts, []string{"--json"}) ||
			slices.Equal(opts, []string{"--json", "--require-ready"}) ||
			slices.Equal(opts, []string{"--json", "--require-ready", "--timeout", "2s"})
	case "restart":
		return slices.Equal(opts, []string{"--json"}) ||
			slices.Equal(opts, []string{"--require-ready", "--json"}) ||
			slices.Equal(opts, []string{"--require-ready", "--timeout", "5s", "--json"})
	case "log":
		for _, source := range []string{"file", "eventlog", "auto"} {
			if slices.Equal(opts, []string{"--source", source, "--component", "nonexistent.w15.fixture", "--json"}) ||
				slices.Equal(opts, []string{"--source", source, "--lines", "5", "--since", "1h ago", "--json"}) {
				return true
			}
		}
		return slices.Equal(opts, []string{"--source", "file", "--lines", "3", "--json"}) ||
			slices.Equal(opts, []string{"--source", "eventlog", "--lines", "3", "--json"})
	default:
		return false
	}
}

func TestServiceQualificationCommandOperands(t *testing.T) {
	fixture := serviceCommandFixture{
		control: `C:\qualification\adctl.exe`, name: "adbind-w20-t01", unrelated: "adbind-w15-unrelated",
		config: `C:\qualification\input\service config.yaml`, binary: `C:\qualification\adbind.exe`,
		keytab: `C:\qualification\input\machine.keytab`, principal: "ADBW20T01$@EU.EXAMPLE.COM",
	}
	enable := []string{
		"enable", "--name", fixture.name, "--config", fixture.config, "--binary", fixture.binary,
		"--keytab", fixture.keytab, "--principal", fixture.principal, "--require-ready", "--json",
	}
	for _, tt := range []struct {
		name string
		args []string
		ok   bool
	}{
		{"qualified install", enable, true},
		{"unrelated ownership probe", []string{"disable", "--name", fixture.unrelated, "--json"}, true},
		{"alternate install target", slices.Replace(slices.Clone(enable), 2, 3, fixture.unrelated), false},
		{"alternate binary", slices.Replace(slices.Clone(enable), 6, 7, `C:\other\adbind.exe`), false},
		{"alternate principal", slices.Replace(slices.Clone(enable), 10, 11, "other@EXAMPLE.COM"), false},
		{"extra option", append(slices.Clone(enable), "--name", "other"), false},
		{"unknown operation", []string{"remove", "--name", fixture.name, "--json"}, false},
		{"no args", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := fixture.allows(tt.args); got != tt.ok {
				t.Fatalf("fixture command admission = %t, want %t", got, tt.ok)
			}
		})
	}
}
