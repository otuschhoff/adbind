//go:build !windows

package adbind

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/hostconfig"
)

type previewFailureWriter struct{ cause error }

func (writer previewFailureWriter) Write([]byte) (int, error) { return 0, writer.cause }

func TestHostPreviewOutputFailureIsNotSuccess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	keytab := filepath.Join(t.TempDir(), "unused.keytab")
	if err := os.WriteFile(keytab, []byte("synthetic unconsumed fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf("domain: {dns_domain: example.invalid}\nkerberos: {keytab: %q}\n", keytab)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("private preview output failure")
	cmd := newLinuxCommand(nil, "dev")
	cmd.SetArgs([]string{"--config", path, "--host-config-dry-run"})
	cmd.SetOut(previewFailureWriter{failure})
	if err := cmd.ExecuteContext(t.Context()); !errors.Is(err, failure) {
		t.Fatalf("preview hid failed output: %v", err)
	}
}

type previewOffsetWriter struct {
	remaining    int
	cause        error
	output       bytes.Buffer
	failed       bool
	afterFailure int
}

func (writer *previewOffsetWriter) Write(data []byte) (int, error) {
	if writer.failed {
		writer.afterFailure++
	}
	count := min(len(data), writer.remaining)
	writer.remaining -= count
	_, _ = writer.output.Write(data[:count]) // bytes.Buffer.Write cannot fail.
	if count != len(data) {
		writer.failed = true
		return count, writer.cause
	}
	return count, nil
}

func TestHostPreviewExactOutputAndEveryFailureOffset(t *testing.T) {
	header := "Dry run only: no listeners, writes or service reloads; application requires validated readiness and ownership.\n"
	plan := []hostconfig.Change{
		{Path: "/private/resolver", Content: []byte("nameserver 127.0.0.1\n"), Mode: 0o644},
		{Path: "/private/krb5", Content: []byte("[realms]\n"), Mode: 0o600, Exclusive: true},
	}
	for _, scenario := range []struct {
		name, expected string
		changes        []hostconfig.Change
	}{
		{"disabled", header, nil},
		{"enabled", header + "--- /private/resolver (mode 0644, owned include: false)\nnameserver 127.0.0.1\n\n--- /private/krb5 (mode 0600, owned include: true)\n[realms]\n\n", plan},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			var output bytes.Buffer
			if err := writeHostConfigPlan(&output, scenario.changes); err != nil || output.String() != scenario.expected {
				t.Fatalf("preview format changed: %q %v", output.String(), err)
			}
			for _, cause := range []error{nil, io.ErrClosedPipe} {
				for offset := 0; offset < len(scenario.expected); offset++ {
					writer := &previewOffsetWriter{remaining: offset, cause: cause}
					err := writeHostConfigPlan(writer, scenario.changes)
					expected := cause
					if expected == nil {
						expected = io.ErrShortWrite
					}
					if !errors.Is(err, expected) || writer.afterFailure != 0 || writer.output.String() != scenario.expected[:offset] {
						t.Fatalf("offset %d cause=%v hidden/retried: output=%q err=%v", offset, cause, writer.output.String(), err)
					}
				}
			}
		})
	}
}

func TestHostPreviewOfflineCommandNeverActivatesRuntimeOptions(t *testing.T) {
	root := t.TempDir()
	fixture, openErr := os.OpenRoot(root)
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if err := fixture.Close(); err != nil {
			t.Error(err)
		}
	})
	path, baseline := filepath.Join(root, "config.yaml"), filepath.Join(root, "resolver")
	baselineBody := []byte("nameserver 192.0.2.1\nsearch previous.invalid\n")
	if err := fixture.WriteFile("resolver", baselineBody, 0o600); err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`domain: {dns_domain: example.invalid}
kerberos: {keytab: %q, join_identity_file: %q}
host_integration:
  resolver: true
  kerberos: true
  ssh: true
  state_dir: %q
  resolver_path: %q
  kerberos_include: %q
  ssh_client_include: %q
  ssh_server_include: %q
`, filepath.Join(root, "unprovisioned.keytab"), filepath.Join(root, "missing-identity.json"),
		filepath.Join(root, "host-state"), baseline, filepath.Join(root, "krb5-include"),
		filepath.Join(root, "ssh-client-include"), filepath.Join(root, "ssh-server-include"))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	for iteration := 0; iteration < 2; iteration++ {
		command := newLinuxCommand(nil, "dev")
		command.SetArgs([]string{
			"--config", path, "--host-config-dry-run", "--pprof", "--pprof-addr", "not-a-bind-address",
			"--log-file", filepath.Join(root, "logs", "should-not-exist.jsonl"), "--flush-cache",
			"--record-socket", filepath.Join(root, "recordings"),
		})
		output.Reset()
		command.SetOut(&output)
		if err := command.ExecuteContext(t.Context()); err != nil {
			t.Fatal("offline preview consulted credentials or activated runtime options", err)
		}
		if !strings.Contains(output.String(), "nameserver 127.0.0.1") ||
			!strings.Contains(output.String(), "EXAMPLE.INVALID") || !strings.Contains(output.String(), "owned include: true") {
			t.Fatalf("preview omitted enabled host plans: %q", output.String())
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("preview created files/directories: %v %v", entries, err)
	}
	after, err := fixture.ReadFile("resolver")
	if err != nil || !bytes.Equal(after, baselineBody) {
		t.Fatalf("preview changed resolver baseline: %q %v", after, err)
	}
}

func TestHostPreviewInvalidPolicyAndCancellationProduceNoPlan(t *testing.T) {
	for _, scenario := range []string{"bad-yaml", "missing-domain", "missing-resolver", "invalid-resolver", "cancel-before", "missing-config", "print-certificate", "renew-certificate"} {
		t.Run(scenario, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "config.yaml")
			body := "domain: {dns_domain: example.invalid}\n"
			switch scenario {
			case "bad-yaml":
				body = "domain: ["
			case "missing-domain":
				body = "{}"
			case "missing-resolver", "invalid-resolver":
				baseline := filepath.Join(root, "resolver")
				body += fmt.Sprintf("host_integration: {resolver: true, resolver_path: %q}\n", baseline)
				if scenario == "invalid-resolver" {
					if err := os.WriteFile(baseline, []byte("nameserver 127.0.0.1\n"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if scenario != "missing-config" {
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if scenario == "cancel-before" {
				cancel()
			}
			command := newLinuxCommand(nil, "dev")
			args := []string{"--config", path, "--host-config-dry-run"}
			switch scenario {
			case "print-certificate":
				args = append(args, "--print-ldap-certificate")
			case "renew-certificate":
				args = append(args, "--renew-ldap-certificate")
			}
			command.SetArgs(args)
			var output bytes.Buffer
			command.SetOut(&output)
			err := command.ExecuteContext(ctx)
			if err == nil || output.Len() != 0 {
				t.Fatalf("invalid/canceled preview looked successful: output=%q err=%v", output.String(), err)
			}
			if scenario == "cancel-before" && !errors.Is(err, context.Canceled) {
				t.Fatal("preview lost cancellation", err)
			}
			if (scenario == "print-certificate" || scenario == "renew-certificate") &&
				!strings.Contains(err.Error(), "cannot be combined with certificate management") {
				t.Fatal("preview activated certificate management", err)
			}
		})
	}
}
