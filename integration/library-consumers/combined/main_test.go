package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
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

func TestQualificationHandoff(t *testing.T) {
	t.Parallel()
	var output bytes.Buffer
	if err := qualificationHandoff(strings.NewReader("continue\n"), &output, 1000); err != nil {
		t.Fatal(err)
	}
	if got := output.String(); got != "combined qualification ready uid=1000\n" {
		t.Fatalf("readiness record = %q", got)
	}

	failedOutput := writerFunc(func([]byte) (int, error) { return 0, io.ErrClosedPipe })
	if err := qualificationHandoff(nil, failedOutput, 1000); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("closed output error = %v, want %v", err, io.ErrClosedPipe)
	}
}

type writerFunc func([]byte) (int, error)

func (write writerFunc) Write(p []byte) (int, error) { return write(p) }
