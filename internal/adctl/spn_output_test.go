//go:build !windows

package adctl

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/join"
)

type spnOutputWriter struct {
	cause error
}

func (writer spnOutputWriter) Write([]byte) (int, error) { return 0, writer.cause }

func TestSPNOutputFailureIsNotSuccess(t *testing.T) {
	failure := errors.New("private output failure")
	input := spnCommandDependencies{
		add: func(context.Context, join.AddSPNOptions) (*join.AddSPNResult, error) {
			return &join.AddSPNResult{SPN: "HTTP/host.example.invalid"}, nil
		},
		list: func(context.Context, join.ListSPNOptions) (*join.ListSPNResult, error) {
			return &join.ListSPNResult{}, nil
		},
		del: func(context.Context, join.DeleteSPNOptions) (*join.DeleteSPNResult, error) {
			return &join.DeleteSPNResult{SPN: "HTTP/host.example.invalid"}, nil
		},
		credentials: func(*cobra.Command, *string, *string) error { return nil },
	}
	for _, args := range [][]string{{"add", "HTTP/host.example.invalid"}, {"list"}, {"del", "HTTP/host.example.invalid"}} {
		cmd := newSPNCommand(input)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs(args)
		cmd.SetOut(spnOutputWriter{cause: failure})
		if err := cmd.ExecuteContext(t.Context()); !errors.Is(err, failure) {
			t.Fatalf("%s hid failed result output: %v", args[0], err)
		}
	}
}

type spnFixture struct {
	add           *join.AddSPNResult
	list          *join.ListSPNResult
	del           *join.DeleteSPNResult
	operationErr  error
	credentialErr error
	operations    int
	credentials   int
}

func newSPNFixture() *spnFixture {
	return &spnFixture{
		add: &join.AddSPNResult{
			SPN: "HTTP/host.example.invalid", ComputerPrincipal: "HOST$@EXAMPLE.INVALID",
			ComputerDN: "CN=HOST,DC=example,DC=invalid", LDAPServer: "dc.example.invalid", KeytabPath: "/private/machine.keytab",
		},
		list: &join.ListSPNResult{KeytabPath: "/private/machine.keytab", SPNs: []string{"HTTP/host.example.invalid", "LDAP/host.example.invalid"}},
		del: &join.DeleteSPNResult{
			SPN: "HTTP/host.example.invalid", ComputerPrincipal: "HOST$@EXAMPLE.INVALID",
			ComputerDN: "CN=HOST,DC=example,DC=invalid", LDAPServer: "dc.example.invalid", KeytabPath: "/private/machine.keytab",
		},
	}
}

func (fixture *spnFixture) command() *cobra.Command {
	command := newSPNCommand(spnCommandDependencies{
		add: func(context.Context, join.AddSPNOptions) (*join.AddSPNResult, error) {
			fixture.operations++
			return fixture.add, fixture.operationErr
		},
		list: func(context.Context, join.ListSPNOptions) (*join.ListSPNResult, error) {
			fixture.operations++
			return fixture.list, fixture.operationErr
		},
		del: func(context.Context, join.DeleteSPNOptions) (*join.DeleteSPNResult, error) {
			fixture.operations++
			return fixture.del, fixture.operationErr
		},
		credentials: func(*cobra.Command, *string, *string) error {
			fixture.credentials++
			return fixture.credentialErr
		},
	})
	command.SilenceErrors, command.SilenceUsage = true, true
	return command
}

func spnFixtureArgs(operation string) []string {
	if operation == "list" {
		return []string{"list"}
	}
	return []string{operation, "HTTP/host.example.invalid"}
}

func TestSPNExactReportsAndEveryOutputFailureOffset(t *testing.T) {
	prefix := "Computer account: HOST$@EXAMPLE.INVALID\nComputer DN: CN=HOST,DC=example,DC=invalid\nLDAP server: dc.example.invalid\nKeytab: /private/machine.keytab\n"
	for _, scenario := range []struct {
		name, operation, expected string
		configure                 func(*spnFixture)
	}{
		{"add-present", "add", "SPN added: HTTP/host.example.invalid\n" + prefix + "Keytab update: SPN entries already present\n", func(*spnFixture) {}},
		{"add-new", "add", "SPN added: HTTP/host.example.invalid\n" + prefix + "Keytab update: added new SPN entries\n", func(f *spnFixture) { f.add.AddedToKeytab = true }},
		{"list", "list", "Keytab: /private/machine.keytab\nHTTP/host.example.invalid\nLDAP/host.example.invalid\n", func(*spnFixture) {}},
		{"list-empty", "list", "Keytab: /private/machine.keytab\nNo SPNs found in keytab.\n", func(f *spnFixture) { f.list.SPNs = nil }},
		{"del-absent", "del", "SPN deleted: HTTP/host.example.invalid\n" + prefix + "AD update: SPN not present\nKeytab update: matching principal entries not present\n", func(*spnFixture) {}},
		{"del-both", "del", "SPN deleted: HTTP/host.example.invalid\n" + prefix + "AD update: SPN removed\nKeytab update: removed matching principal entries\n", func(f *spnFixture) { f.del.RemovedFromAD, f.del.RemovedFromKeytab = true, true }},
		{"del-ad", "del", "SPN deleted: HTTP/host.example.invalid\n" + prefix + "AD update: SPN removed\nKeytab update: matching principal entries not present\n", func(f *spnFixture) { f.del.RemovedFromAD = true }},
		{"del-keytab", "del", "SPN deleted: HTTP/host.example.invalid\n" + prefix + "AD update: SPN not present\nKeytab update: removed matching principal entries\n", func(f *spnFixture) { f.del.RemovedFromKeytab = true }},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			fixture := newSPNFixture()
			scenario.configure(fixture)
			command := fixture.command()
			var output bytes.Buffer
			command.SetOut(&output)
			command.SetArgs(spnFixtureArgs(scenario.operation))
			if err := command.ExecuteContext(t.Context()); err != nil || output.String() != scenario.expected || fixture.operations != 1 {
				t.Fatalf("valid output/operation changed: output=%q calls=%d err=%v", output.String(), fixture.operations, err)
			}
			for _, cause := range []error{nil, io.ErrClosedPipe} {
				for offset := 0; offset < len(scenario.expected); offset++ {
					fixture := newSPNFixture()
					scenario.configure(fixture)
					command := fixture.command()
					writer := &spnOffsetWriter{remaining: offset, cause: cause}
					command.SetOut(writer)
					command.SetArgs(spnFixtureArgs(scenario.operation))
					err := command.ExecuteContext(t.Context())
					expected := cause
					if expected == nil {
						expected = io.ErrShortWrite
					}
					if !errors.Is(err, expected) || fixture.operations != 1 || writer.afterFailure != 0 ||
						writer.output.String() != scenario.expected[:offset] || !strings.Contains(err.Error(), "completed, but result output failed") {
						t.Fatalf("offset %d cause=%v hidden/retried: output=%q calls=%d err=%v", offset, cause, writer.output.String(), fixture.operations, err)
					}
				}
			}
		})
	}
}

type spnOffsetWriter struct {
	remaining    int
	cause        error
	output       bytes.Buffer
	failed       bool
	afterFailure int
}

func (writer *spnOffsetWriter) Write(data []byte) (int, error) {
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

func TestSPNOperationFailureNilResultAndCancellationDoNotReportSuccess(t *testing.T) {
	failure := errors.New("synthetic provider failure")
	for _, operation := range []string{"add", "list", "del"} {
		for _, scenario := range []string{"provider-failure", "nil-result", "cancel-before", "credentials-failure"} {
			t.Run(operation+"/"+scenario, func(t *testing.T) {
				fixture := newSPNFixture()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				switch scenario {
				case "provider-failure":
					fixture.operationErr = failure
				case "nil-result":
					fixture.add, fixture.list, fixture.del = nil, nil, nil
				case "cancel-before":
					cancel()
				case "credentials-failure":
					if operation == "list" {
						t.Skip("local list does not request credentials")
					}
					fixture.credentialErr = failure
				}
				command := fixture.command()
				command.SetArgs(spnFixtureArgs(operation))
				var output bytes.Buffer
				command.SetOut(&output)
				err := command.ExecuteContext(ctx)
				if err == nil || output.Len() != 0 {
					t.Fatalf("failure became success: %q %v", output.String(), err)
				}
				switch scenario {
				case "cancel-before":
					if !errors.Is(err, context.Canceled) || fixture.operations != 0 || fixture.credentials != 0 {
						t.Fatal("cancellation reached credentials/operation", err)
					}
				case "credentials-failure":
					if !errors.Is(err, failure) || fixture.operations != 0 {
						t.Fatal("credential failure reached operation", err)
					}
				case "provider-failure":
					if !errors.Is(err, failure) || fixture.operations != 1 {
						t.Fatal("provider cause lost or retried", err)
					}
				case "nil-result":
					if fixture.operations != 1 || !strings.Contains(err.Error(), "no verified result") {
						t.Fatal("nil provider result silently accepted", err)
					}
				}
			})
		}
	}
}

func TestSPNListFlagsAndComparisonOutput(t *testing.T) {
	t.Run("flag combinations", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			args       []string
			wantErr    bool
			wantAD     bool
			wantKeytab bool
			wantServer string
			wantCalls  int
		}{
			{name: "default checks both", args: []string{"list"}, wantAD: true, wantKeytab: true, wantCalls: 1},
			{name: "ad-only", args: []string{"list", "--ad-only", "--server", "dc1.example.invalid"}, wantAD: true, wantKeytab: false, wantServer: "dc1.example.invalid", wantCalls: 1},
			{name: "keytab-only", args: []string{"list", "--keytab-only"}, wantAD: false, wantKeytab: true, wantCalls: 1},
			{name: "mutually exclusive flags", args: []string{"list", "--ad-only", "--keytab-only"}, wantErr: true, wantCalls: 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var gotOpts join.ListSPNOptions
				calls := 0
				cmd := newSPNCommand(spnCommandDependencies{
					list: func(_ context.Context, opts join.ListSPNOptions) (*join.ListSPNResult, error) {
						calls++
						gotOpts = opts
						return &join.ListSPNResult{
							CheckedAD:         opts.CheckAD,
							CheckedKeytab:     opts.CheckKeytab,
							KeytabPath:        "/private/machine.keytab",
							ComputerPrincipal: "HOST$@EXAMPLE.INVALID",
							ComputerDN:        "CN=HOST,DC=example,DC=invalid",
							LDAPServer:        "dc1.example.invalid",
						}, nil
					},
				})
				cmd.SilenceErrors, cmd.SilenceUsage = true, true
				var out bytes.Buffer
				cmd.SetOut(&out)
				cmd.SetArgs(tc.args)
				err := cmd.ExecuteContext(t.Context())
				if (err != nil) != tc.wantErr {
					t.Fatalf("err = %v, wantErr = %t", err, tc.wantErr)
				}
				if calls != tc.wantCalls {
					t.Fatalf("calls = %d, want %d", calls, tc.wantCalls)
				}
				if !tc.wantErr && (gotOpts.CheckAD != tc.wantAD || gotOpts.CheckKeytab != tc.wantKeytab || gotOpts.LDAPServer != tc.wantServer) {
					t.Fatalf("opts = %+v, want CheckAD=%t CheckKeytab=%t LDAPServer=%q", gotOpts, tc.wantAD, tc.wantKeytab, tc.wantServer)
				}
			})
		}
	})

	t.Run("ad-only output", func(t *testing.T) {
		got := formatSPNListReport(&join.ListSPNResult{
			CheckedAD:         true,
			ComputerPrincipal: "HOST$@EXAMPLE.INVALID",
			ComputerDN:        "CN=HOST,DC=example,DC=invalid",
			LDAPServer:        "dc1.example.invalid",
			ADSPNs:            []string{"HOST/host.example.invalid", "HTTP/host.example.invalid"},
		})
		want := "Computer account: HOST$@EXAMPLE.INVALID\nComputer DN: CN=HOST,DC=example,DC=invalid\nLDAP server: dc1.example.invalid\nAD SPNs:\nHOST/host.example.invalid\nHTTP/host.example.invalid\n"
		if got != want {
			t.Fatalf("got:\n%s\nwant:\n%s", got, want)
		}
	})

	t.Run("both matching case-insensitively across realm", func(t *testing.T) {
		got := formatSPNListReport(&join.ListSPNResult{
			CheckedAD:         true,
			CheckedKeytab:     true,
			ComputerPrincipal: "HOST$@EXAMPLE.INVALID",
			ComputerDN:        "CN=HOST,DC=example,DC=invalid",
			LDAPServer:        "dc1.example.invalid",
			ADSPNs:            []string{"HOST/host.example.invalid", "HTTP/host.example.invalid"},
			KeytabPath:        "/private/machine.keytab",
			SPNs:              []string{"HTTP/host.example.invalid@EXAMPLE.INVALID", "host/host.example.invalid@EXAMPLE.INVALID"},
		})
		if !strings.Contains(got, "Status: AD and keytab SPNs match\n") {
			t.Fatalf("expected matching status, got:\n%s", got)
		}
	})

	t.Run("both differing highlights drift", func(t *testing.T) {
		got := formatSPNListReport(&join.ListSPNResult{
			CheckedAD:         true,
			CheckedKeytab:     true,
			ComputerPrincipal: "HOST$@EXAMPLE.INVALID",
			ComputerDN:        "CN=HOST,DC=example,DC=invalid",
			LDAPServer:        "dc1.example.invalid",
			ADSPNs:            []string{"HOST/host.example.invalid", "LDAP/host.example.invalid"},
			KeytabPath:        "/private/machine.keytab",
			SPNs:              []string{"HTTP/host.example.invalid@EXAMPLE.INVALID", "host/host.example.invalid@EXAMPLE.INVALID"},
		})
		if !strings.Contains(got, "Status: AD and keytab SPNs differ\n") ||
			!strings.Contains(got, "Only in AD:\n  LDAP/host.example.invalid\n") ||
			!strings.Contains(got, "Only in keytab:\n  HTTP/host.example.invalid@EXAMPLE.INVALID\n") {
			t.Fatalf("unexpected diff report:\n%s", got)
		}
	})
}
