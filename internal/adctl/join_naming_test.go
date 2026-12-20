//go:build !windows

package adctl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/join"
)

func joinCommandFixture(t *testing.T, hostname, entries string, terminal bool) (*cobra.Command, *bytes.Buffer, *int, *join.Options) {
	t.Helper()
	var output bytes.Buffer
	prompts := new(int)
	received := new(join.Options)
	input := joinCommandDependencies{
		hostname: func() (string, error) { return hostname, nil },
		terminal: func(io.Reader) bool { return terminal },
		line: func(ctx context.Context, source io.Reader) (string, error) {
			if err := ctx.Err(); err != nil {
				return "", err
			}
			var line []byte
			var unit [1]byte
			for {
				n, err := source.Read(unit[:])
				if err != nil {
					return "", err
				}
				if n == 0 {
					return "", io.ErrNoProgress
				}
				if unit[0] == '\n' {
					return string(line), nil
				}
				line = append(line, unit[0])
			}
		},
		password: func(context.Context, io.Reader) (string, error) { *prompts++; return " \tfixture secret \t ", nil },
		run: func(ctx context.Context, opts join.Options) (*join.Result, error) {
			*received = opts
			return &join.Result{ComputerPrincipal: strings.ToUpper(opts.ComputerName) + "$@EXAMPLE.COM"}, ctx.Err()
		},
	}
	command := newJoinCommand(input)
	command.SilenceErrors, command.SilenceUsage = true, true
	command.SetIn(strings.NewReader(entries))
	command.SetOut(&output)
	command.SetErr(&output)
	return command, &output, prompts, received
}

func TestLinuxJoinCLINamePromptsAndPasswordBytes(t *testing.T) {
	for _, test := range []struct {
		name, host, entries, want string
		args                      []string
		prompts                   int
	}{
		{"default", "HOST.example.com", "", "host", []string{"--user", "admin"}, 0},
		{"fifteen", "ABCDEFGHIJKLMNO.example.com", "", "abcdefghijklmno", []string{"--user", "admin"}, 0},
		{"override", "LONGER-PHYSICAL-HOST.example.com", "", "alt", []string{"--user", "admin", "--computer-name", "ALT"}, 0},
		{"reprompt", "ABCDEFGHIJKLMNOP.example.com", "\ninvalid.name\nHOST$\nABCDEFGHIJKLMNOP\nVALID-ALT\n", "valid-alt", []string{"--user", "admin"}, 5},
		{"username-after-name", "ABCDEFGHIJKLMNOP.example.com", "alt\nadmin\n", "alt", nil, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			cmd, out, passwords, received := joinCommandFixture(t, test.host, test.entries, true)
			cmd.SetArgs(test.args)
			if err := cmd.ExecuteContext(context.Background()); err != nil {
				t.Fatal(err)
			}
			if received.ComputerName != test.want || received.AdminUser != "admin" || received.AdminPassword != " \tfixture secret \t " || *passwords != 1 {
				t.Fatal("validated identity/input bytes did not reach join")
			}
			if strings.Count(out.String(), "Computer name (max 15 chars, without $): ") != test.prompts || strings.Contains(out.String(), "fixture secret") {
				t.Fatal("wrong prompt count or leaked secret")
			}
		})
	}
}

func TestLinuxJoinCLIFlagsReachSharedOperation(t *testing.T) {
	cmd, _, passwords, received := joinCommandFixture(t, "physical.example.com", "", true)
	cmd.SetArgs([]string{
		"--domain", "example.com", "--user", "admin",
		"--server", "ldaps://dc.example.com:1636", "--tls-ca", "/etc/adbind/ca.pem",
		"--ou", `OU=Lab\, Computers,DC=example,DC=com`, "--computer-name", "ALT",
		"--keytab", "/etc/adbind/machine.keytab", "--krb5-conf", "/etc/adbind/krb5.conf", "--verbose",
	})
	if err := cmd.ExecuteContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if *passwords != 1 || received.Domain != "example.com" || received.AdminUser != "admin" ||
		received.LDAPServer != "ldaps://dc.example.com:1636" || received.TLSCAPath != "/etc/adbind/ca.pem" ||
		received.ComputerOU != `OU=Lab\, Computers,DC=example,DC=com` || received.ComputerName != "alt" ||
		received.KeytabPath != "/etc/adbind/machine.keytab" || received.Krb5ConfPath != "/etc/adbind/krb5.conf" || !received.Verbose {
		t.Fatal("controller join flags were dropped or substituted")
	}
}

func TestLinuxJoinCLIFailuresNeverRequestSecretsOrMutate(t *testing.T) {
	for _, test := range []struct {
		name, host, entries, diagnostic string
		terminal                        bool
		args                            []string
	}{
		{"nonTTY-long", "ABCDEFGHIJKLMNOP.example.com", "", "--computer-name", false, nil},
		{"nonTTY-user", "host.example.com", "", "--user", false, nil},
		{"nonTTY-password", "host.example.com", "", "admin password", false, []string{"--user", "admin"}},
		{"suffix", "host.example.com", "", "without $", true, []string{"--computer-name", "HOST$"}},
		{"explicit-fqdn", "host.example.com", "", "without DNS labels", true, []string{"--computer-name", "host.example"}},
		{"explicit-empty", "host.example.com", "", "cannot be empty", true, []string{"--computer-name", ""}},
		{"explicit-long", "host.example.com", "", "NetBIOS limit", true, []string{"--computer-name", "ABCDEFGHIJKLMNOP"}},
		{"eof", "ABCDEFGHIJKLMNOP.example.com", "", "EOF", true, nil},
		{"invalid-hostname", "bad host.example.com", "", "unsupported DNS", true, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			cmd, _, passwords, received := joinCommandFixture(t, test.host, test.entries, test.terminal)
			cmd.SetArgs(test.args)
			err := cmd.ExecuteContext(context.Background())
			if err == nil || !strings.Contains(err.Error(), test.diagnostic) || *passwords != 0 || received.ComputerName != "" {
				t.Fatal("expected explicit pre-secret/pre-mutation failure", err)
			}
		})
	}
	for _, canceled := range []bool{false, true} {
		cmd, _, passwords, received := joinCommandFixture(t, "host.example.com", "", true)
		cmd.SetArgs([]string{"--user", "admin"})
		if !canceled {
			cmd = newJoinCommand(joinCommandDependencies{hostname: func() (string, error) { return "", errors.New("hostname unavailable") }})
			cmd.SilenceErrors, cmd.SilenceUsage = true, true
		}
		ctx, cancel := context.WithCancel(context.Background())
		if canceled {
			cancel()
		}
		err := cmd.ExecuteContext(ctx)
		cancel()
		if err == nil || canceled && !errors.Is(err, context.Canceled) || *passwords != 0 || received.ComputerName != "" {
			t.Fatal("hostname failure/cancellation was ignored", err)
		}
	}
}

func TestLinuxJoinExplicitOrderedRulesAndFailures(t *testing.T) {
	root := t.TempDir()
	rules := filepath.Join(root, "rules")
	if err := os.WriteFile(rules, []byte("abcdefghijklmnop:bad.name\nabcdefghijklmnop:HOST$\nabcdefghijklmnop:LONGERTHANFIFTEEN\nabcdefghijklmnop:good-alt\nabcdefghijklmnop:later\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd, out, _, received := joinCommandFixture(t, "ABCDEFGHIJKLMNOP.example.com", "", true)
	cmd.SetArgs([]string{"--user", "admin", "--computer-name-short-rules", rules})
	if err := cmd.ExecuteContext(context.Background()); err != nil || received.ComputerName != "good-alt" ||
		!strings.Contains(out.String(), `Using shortened computer name "good-alt"`) {
		t.Fatal("ordered first-valid-match rule did not select/report valid syntax", err)
	}
	for _, data := range []string{"malformed", strings.Repeat("x", (64<<10)+1)} {
		if err := os.WriteFile(rules, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd, _, passwords, _ := joinCommandFixture(t, "host.example.com", "", true)
		cmd.SetArgs([]string{"--computer-name-short-rules", rules})
		if err := cmd.ExecuteContext(context.Background()); err == nil || *passwords != 0 {
			t.Fatal("malformed/oversized explicit rules ignored", err)
		}
	}
	if _, _, err := deriveComputerNameFromShortRules("ABCDEFGHIJKLMNOP", filepath.Join(root, "missing")); err == nil {
		t.Fatal("unreadable explicit rules ignored")
	}
	for _, data := range []string{"other:alt\n", "abcdefghijklmnop:bad.name\n"} {
		if err := os.WriteFile(rules, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		cmd, out, _, received := joinCommandFixture(t, "ABCDEFGHIJKLMNOP.example.com", "good-alt\n", true)
		cmd.SetArgs([]string{"--user", "admin", "--computer-name-short-rules", rules})
		if err := cmd.ExecuteContext(context.Background()); err != nil || received.ComputerName != "good-alt" ||
			!strings.Contains(out.String(), "No shortening rule") {
			t.Fatal("no-valid-rule outcome did not report and prompt", err)
		}
	}
}
