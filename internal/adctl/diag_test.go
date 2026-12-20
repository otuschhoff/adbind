package adctl

import (
	"testing"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func TestDiagnosticSubcommandsRegistered(t *testing.T) {
	root := newControlCommand(logging.NewStartupLogger(true))
	for _, path := range [][]string{
		{"krbdiag"},
		{"krbdiag", "legacy-discovery"},
		{"krbdiag", "tgs"},
		{"krbdiag", "ccache"},
		{"dnsdiag"},
		{"dnsdiag", "live-test"},
	} {
		cmd, _, err := root.Find(path)
		if err != nil || cmd == nil || cmd.Name() != path[len(path)-1] {
			t.Fatalf("expected subcommand %v, got (%v, %v)", path, cmd, err)
		}
	}
}
