package sshconfig

import (
	"strings"
	"testing"
)

func TestRenderSSHDConfig_RewritesAndAppends(t *testing.T) {
	in := "#KerberosAuthentication no\nGSSAPIAuthentication no\n\n"
	out, changed := renderSSHDConfig(in)
	if !changed {
		t.Fatalf("expected changed")
	}
	// Must set all required directives.
	for _, want := range []string{
		"KerberosAuthentication yes",
		"KerberosTicketCleanup no",
		"GSSAPIAuthentication yes",
		"GSSAPICleanupCredentials no",
		"GSSAPIKeyExchange yes",
	} {
		if !containsLine(out, want) {
			t.Fatalf("expected output to contain %q; got:\n%s", want, out)
		}
	}
}

func TestRenderSSHConfig_AddsHostStarBlock(t *testing.T) {
	in := "Host example.com\n  GSSAPIAuthentication no\n"
	out, changed := renderSSHConfig(in)
	if !changed {
		t.Fatalf("expected changed")
	}
	if !containsLine(out, "Host *") {
		t.Fatalf("expected Host * block added; got:\n%s", out)
	}
	for _, want := range []string{
		"    GSSAPIAuthentication yes",
		"    GSSAPIDelegateCredentials yes",
		"    GSSAPITrustDns yes",
	} {
		if !containsLine(out, want) {
			t.Fatalf("expected output to contain %q; got:\n%s", want, out)
		}
	}
}

func TestRenderSSHConfig_UpdatesExistingHostStarBlock(t *testing.T) {
	in := "Host *\n    GSSAPIAuthentication no\n\nHost other\n  Foo bar\n"
	out, changed := renderSSHConfig(in)
	if !changed {
		t.Fatalf("expected changed")
	}
	if !containsLine(out, "    GSSAPIAuthentication yes") {
		t.Fatalf("expected Host * directive updated; got:\n%s", out)
	}
	if !containsLine(out, "    GSSAPIDelegateCredentials yes") {
		t.Fatalf("expected missing directive inserted; got:\n%s", out)
	}
	if !containsLine(out, "Host other") {
		t.Fatalf("expected other host block preserved; got:\n%s", out)
	}
}

func containsLine(body string, line string) bool {
	// Simple contains with newline boundaries to reduce false positives.
	return strings.Contains(body, "\n"+line+"\n") || strings.HasPrefix(body, line+"\n") || strings.HasSuffix(body, "\n"+line+"\n")
}
