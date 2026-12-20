//go:build linux

package adctl

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestLinuxShippedJoinPreSecretRefusals(t *testing.T) {
	dir := t.TempDir()
	build := exec.CommandContext(t.Context(), "go", "install", "../../cmd/adctl")
	build.Env = append(os.Environ(), "GOBIN="+dir)
	if body, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build shipped controller: %v\n%s", err, body)
	}
	rules := filepath.Join(dir, "malformed-rules")
	if err := os.WriteFile(rules, []byte("not a match:replacement rule\nbad\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cmd  *exec.Cmd
		want string
	}{
		{
			name: "long name",
			cmd:  exec.CommandContext(t.Context(), "./adctl", "join", "--computer-name", "ABCDEFGHIJKLMNOP"),
			want: "NetBIOS limit",
		},
		{
			name: "dollar suffix",
			cmd:  exec.CommandContext(t.Context(), "./adctl", "join", "--computer-name", "HOST$"),
			want: "without $",
		},
		{
			name: "long DNS name",
			cmd:  exec.CommandContext(t.Context(), "./adctl", "join", "--computer-name", "host.example.com"),
			want: "NetBIOS limit",
		},
		{
			name: "short DNS name",
			cmd:  exec.CommandContext(t.Context(), "./adctl", "join", "--computer-name", "host.example"),
			want: "without DNS labels",
		},
		{
			name: "malformed rules",
			cmd:  exec.CommandContext(t.Context(), "./adctl", "join", "--computer-name-short-rules", "malformed-rules"),
			want: "invalid rule",
		},
		{
			name: "no terminal",
			cmd:  exec.CommandContext(t.Context(), "./adctl", "join"),
			want: "interactive terminal",
		},
		{
			name: "explicit user without terminal",
			cmd:  exec.CommandContext(t.Context(), "./adctl", "join", "--user", "admin"),
			want: "interactive terminal",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.cmd.Dir = dir
			tc.cmd.Stdin = strings.NewReader("")
			body, err := tc.cmd.CombinedOutput()
			output := string(body)
			if err == nil || strings.Contains(output, "Joined ") || strings.Contains(output, "Admin password:") ||
				strings.Contains(output, "Admin user:") {
				t.Fatal("shipped controller prompted automation for secrets or reported success", err, output)
			}
			if !strings.Contains(output, tc.want) {
				t.Fatalf("shipped controller did not report %q: %v\n%s", tc.want, err, output)
			}
		})
	}
}
