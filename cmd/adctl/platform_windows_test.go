package main

import (
	"io"
	"strings"
	"testing"
)

func TestWindowsUnsupportedCommandsFailBeforePromptOrMutation(t *testing.T) {
	for _, args := range [][]string{
		{"join", "--domain", "example.test"}, {"spn", "add", "host/fixture"},
		{"spn", "list"}, {"spn", "del", "host/fixture"}, {"service"},
		{"service", "enable"}, {"service", "disable"}, {"service", "show"},
		{"service", "restart"}, {"service", "status"}, {"service", "log", "--follow"},
	} {
		cmd := newControlCommand()
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "unsupported on Windows") {
			t.Fatalf("unsupported command %v was not rejected: %v", args, err)
		}
	}
}
