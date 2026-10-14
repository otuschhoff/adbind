package main

import (
	"bytes"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/internal/releasepkg"
)

func TestReleaseCommandModes(t *testing.T) {
	for _, args := range [][]string{
		{"-version", "bad"}, {"-validate-version", "-version", "bad"},
		{"-delivery-files", "-version", "bad"},
		{"-delivery-files", "-version", "dev", "-target", "linux-386"},
		{"-verify-delivery", "-finalize-delivery", "-version", "dev"},
		{"-verify-delivery", "-target", "linux-amd64", "-version", "dev"},
		{"-delivery-files", "-validate-version", "-version", "dev"},
		{"-validate-version", "-version", "dev", "extra"}, {"-unknown"},
		{"-verify-delivery", "-output-dir", t.TempDir(), "-version", "dev"},
		{"-finalize-delivery", "-output-dir", t.TempDir(), "-version", "dev"},
	} {
		var stdout, stderr bytes.Buffer
		if err := run(args, &stdout, &stderr); err == nil || stdout.Len() != 0 {
			t.Fatal("invalid command produced success/output", args, err, stdout.String())
		}
	}
	if err := run([]string{"-validate-version", "-version", "v1.2.3"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"-help"}, io.Discard, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Fatal("help behavior changed", err)
	}
}

func TestReleaseCommandPublicationPaths(t *testing.T) {
	for _, target := range []string{"", "linux-amd64", "linux-arm64", "windows-amd64"} {
		args := []string{"-delivery-files", "-version", "v1.2.3", "-output-dir", "dist", "-target", target}
		var output bytes.Buffer
		if err := run(args, &output, io.Discard); err != nil {
			t.Fatal(err)
		}
		names, err := releasepkg.DeliveryFiles("v1.2.3", target)
		if err != nil {
			t.Fatal(err)
		}
		want := "dist/" + strings.Join(names, "\ndist/") + "\n"
		if output.String() != want {
			t.Fatalf("wrong exact action paths: %q, want %q", output.String(), want)
		}
	}
}

type failedWriter struct{}

func (failedWriter) Write([]byte) (int, error) {
	return 0, errors.New("output failed")
}

func TestReleaseCommandOutputFailure(t *testing.T) {
	if err := run([]string{"-delivery-files", "-version", "dev"}, failedWriter{}, io.Discard); err == nil {
		t.Fatal("failed publication path output reported success")
	}
}
