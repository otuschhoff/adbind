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
		{"-version", "bad"},
		{"-validate-version", "-version", "bad"},
		{"-delivery-files", "-version", "bad"},
		{"-delivery-files", "-version", "dev", "-target", "linux-386"},
		{"-verify-delivery", "-finalize-delivery", "-version", "dev"},
		{"-verify-delivery", "-target", "linux-amd64", "-version", "dev"},
		{"-delivery-files", "-validate-version", "-version", "dev"},
		{"-validate-version", "-version", "dev", "extra"},
		{"-unknown"},
		{"-verify-delivery", "-output-dir", t.TempDir(), "-version", "dev"},
		{"-finalize-delivery", "-output-dir", t.TempDir(), "-version", "dev"},
		{"-query-support", "-verify-query-support"},
		{"-query-support", "-target", "linux-amd64"},
		{"-verify-query-support", "-version", "dev"},
		{"-query-support", "-artifact-dir", t.TempDir()},
		{"-query-support", "-source-dir", t.TempDir()},
		{"-verify-query-support", "-source-dir", t.TempDir()},
	} {
		var stdout, stderr bytes.Buffer
		if err := run(nil, args, &stdout, &stderr); err == nil || stdout.Len() != 0 {
			t.Fatal("invalid command produced success/output", args, err, stdout.String())
		}
	}
	if err := run(nil, []string{"-validate-version", "-version", "v1.2.3"}, io.Discard, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := run(nil, []string{"-help"}, io.Discard, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Fatal("help behavior changed", err)
	}
}

func TestReleaseCommandPublicationPaths(t *testing.T) {
	for _, target := range []string{"", "linux-amd64", "linux-arm64", "windows-amd64"} {
		args := []string{"-delivery-files", "-version", "v1.2.3", "-output-dir", "dist", "-target", target}
		var output bytes.Buffer
		if err := run(nil, args, &output, io.Discard); err != nil {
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

type shortWriter struct{}

func (shortWriter) Write(data []byte) (int, error) {
	return len(data) / 2, nil
}

func TestReleaseCommandOutputFailure(t *testing.T) {
	if err := run(nil, []string{"-delivery-files", "-version", "dev"}, failedWriter{}, io.Discard); err == nil {
		t.Fatal("failed publication path output reported success")
	}
	if err := run(nil, []string{"-query-support", "-source-dir", "../.."}, failedWriter{}, io.Discard); err == nil {
		t.Fatal("failed query support output reported success")
	}
	if err := run(nil, []string{"-query-support", "-source-dir", "../.."}, shortWriter{}, io.Discard); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short query support write: got %v, want %v", err, io.ErrShortWrite)
	}
}

func TestQuerySupportCommand(t *testing.T) {
	var output bytes.Buffer
	if err := run(nil, []string{"-query-support", "-source-dir", "../.."}, &output, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), `"query_only": true`) {
		t.Fatal("query support was not emitted")
	}
	output.Reset()
	if err := run(nil, []string{"-verify-query-support", "-source-dir", "../.."}, &output, io.Discard); err != nil || output.Len() != 0 {
		t.Fatal("readonly query support verification failed", err)
	}
}
