//go:build !windows

package adctl

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
)

func TestSPNCommandCancellationPrecedesCredentialsAndConfig(t *testing.T) {
	for _, args := range [][]string{{"add", "HTTP/host.example.com"}, {"list"}, {"del", "HTTP/host.example.com"}} {
		t.Run(args[0], func(t *testing.T) {
			cmd := newSPNCmd(nil)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			var output bytes.Buffer
			cmd.SetArgs(args)
			cmd.SetIn(strings.NewReader(""))
			cmd.SetOut(&output)
			cmd.SetErr(&output)
			err := cmd.ExecuteContext(ctx)
			if !errors.Is(err, context.Canceled) || strings.Contains(output.String(), "Admin password:") {
				t.Fatal("canceled SPN command requested credentials or loaded config", err)
			}
		})
	}
}
