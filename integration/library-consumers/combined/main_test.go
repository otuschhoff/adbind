package main

import (
	"os"
	"testing"
)

func TestInvalidInvocationRequiresExplicitInputs(t *testing.T) {
	original := os.Args
	t.Cleanup(func() { os.Args = original })
	for _, arguments := range [][]string{{"consumer"}, {"consumer", "keytab", "CA"}, {"consumer", "keytab", "CA", "DNS", "--unknown"}} {
		os.Args = arguments
		if err := run(); err == nil {
			t.Fatal("incomplete/unrecognized invocation accepted", arguments)
		}
	}
}
