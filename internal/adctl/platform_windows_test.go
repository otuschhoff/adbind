package adctl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/windowsinstall"
	"github.com/otuschhoff/adbind/pkg/windowsjoin"
)

func TestWindowsUnsupportedCommandsFailBeforePromptOrMutation(t *testing.T) {
	for _, args := range [][]string{
		{"spn", "add", "host/fixture"},
		{"spn", "list"},
		{"spn", "del", "host/fixture"},
	} {
		cmd := newControlCommand(nil)
		cmd.SetOut(io.Discard)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "unsupported on Windows") {
			t.Fatalf("unsupported command %v was not rejected: %v", args, err)
		}
	}
}

func TestWindowsJoinDryRunAndLiveGate(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		called := false
		cmd := newWindowsJoinCommand(nil, func(o windowsjoin.Options) (windowsjoin.Plan, error) {
			called = true
			if !o.DryRun || o.Domain != "ad.example.com" || o.Account != "ADBW20T01$" ||
				o.Server != "dc.ad.example.com" || o.User != "delegate@ad.example.com" ||
				o.OwnershipRecord != `C:\Private\ownership.json` {
				t.Fatal("join flags did not reach option validation", o)
			}
			return windowsjoin.BuildPlan(o, "HOST")
		})
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(io.Discard)
		args := []string{
			"--domain", "ad.example.com", "--account", "ADBW20T01$", "--server", "dc.ad.example.com",
			"--user", "delegate@ad.example.com", "--ou", "CN=Computers,DC=ad,DC=example,DC=com",
			"--keytab", `C:\Private\candidate.keytab`, "--ownership-record", `C:\Private\ownership.json`,
		}
		if dryRun {
			args = append(args, "--dry-run", "--json")
		}
		cmd.SetArgs(args)
		err := cmd.Execute()
		if !dryRun {
			if !errors.Is(err, windowsjoin.ErrUnqualified) || called || output.Len() != 0 {
				t.Fatal("unqualified mutation passed the gate", err)
			}
		} else {
			var p windowsjoin.Plan
			if err != nil || !called || json.Unmarshal(output.Bytes(), &p) != nil || !p.DryRun ||
				p.Permission != "unverified" || p.ReadOnlyAD || p.SchemaVersion != 1 {
				t.Fatal("dry-run output hides uncertainty or implies mutation", err)
			}
		}
		for _, forbidden := range []string{"password", "admin-password", "force", "reset-host"} {
			if cmd.Flags().Lookup(forbidden) != nil {
				t.Fatal("unsafe join option registered", forbidden)
			}
		}
	}
}

func TestWindowsJoinResolvedOptionsAndGate(t *testing.T) {
	for _, mode := range []string{"dry-run", "live", "gated", "resolve failure", "cancelled resolution"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var events []string
			var output, diagnostics bytes.Buffer
			secret := []byte("test-secret")
			cause := errors.New("discovery failed")
			resolved := windowsjoin.Options{
				Domain: "ad.example.com", Server: "dc.ad.example.com", User: "delegate@AD.EXAMPLE.COM",
				Account: "_HOST$", OU: "CN=Computers,DC=ad,DC=example,DC=com",
				Keytab: `C:\Private\adbind.keytab`, OwnershipRecord: `C:\Private\ownership.json`,
				DryRun: mode == "dry-run",
			}
			cmd := newWindowsJoinResolvedCommand(
				func(o windowsjoin.Options) (windowsjoin.Plan, error) {
					events = append(events, "validate")
					if o != resolved {
						t.Fatal("validator received unresolved options", o)
					}
					return windowsjoin.BuildPlan(o, "HOST")
				},
				func() error {
					events = append(events, "gate")
					if mode == "gated" {
						return windowsjoin.ErrUnqualified
					}
					return nil
				},
				func(_ context.Context, o windowsjoin.Options, _ []byte) (windowsjoin.Result, error) {
					events = append(events, "run")
					if o != resolved {
						t.Fatal("runner received unresolved options", o)
					}
					return windowsjoin.Result{SchemaVersion: 1, Status: "published"}, nil
				},
				func(io.Writer) ([]byte, error) {
					events = append(events, "password")
					return secret, nil
				},
				func(_ context.Context, _ windowsjoin.Options, out io.Writer) (windowsjoin.Options, error) {
					events = append(events, "resolve")
					if mode == "resolve failure" {
						return windowsjoin.Options{}, cause
					}
					if mode == "cancelled resolution" {
						cancel()
					}
					_, err := io.WriteString(out, "Username: ")
					return resolved, err
				})
			cmd.SetOut(&output)
			cmd.SetErr(&diagnostics)
			if mode == "dry-run" {
				cmd.SetArgs([]string{"--dry-run"})
			} else {
				cmd.SetArgs(nil)
			}
			err := cmd.ExecuteContext(ctx)
			want := "gate,resolve,validate,password,run"
			switch mode {
			case "dry-run":
				want = "resolve,validate"
				var plan windowsjoin.Plan
				if err != nil || json.Unmarshal(output.Bytes(), &plan) != nil || plan.Principal != "_HOST$@AD.EXAMPLE.COM" {
					t.Fatal("default planning output is not clean JSON", output.String(), err)
				}
			case "live":
				if err != nil || len(bytes.Trim(secret, "\x00")) != 0 {
					t.Fatal("resolved live runner failed or retained input", err)
				}
			case "gated":
				want = "gate"
				if !errors.Is(err, windowsjoin.ErrUnqualified) || strings.Contains(diagnostics.String(), "Username:") {
					t.Fatal("gate allowed discovery or prompts", err)
				}
			case "resolve failure":
				want = "gate,resolve"
				if !errors.Is(err, cause) {
					t.Fatal("resolution failure hidden", err)
				}
			case "cancelled resolution":
				want = "gate,resolve"
				if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "resolve join options:") || output.Len() != 0 {
					t.Fatal("cancelled resolution continued", err)
				}
			}
			if strings.Join(events, ",") != want || strings.Contains(output.String(), "Username:") {
				t.Fatal("incorrect resolution/input/output order", events, output.String())
			}
		})
	}
}

func TestWindowsJoinCancellationAfterPassword(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := newControlCommand(nil)
	cmd.SetContext(ctx)
	cmd.SetErr(io.Discard)
	var output bytes.Buffer
	cmd.SetOut(&output)
	secret := []byte{1, 2, 3}
	err := executeWindowsJoin(cmd, windowsjoin.Options{},
		func(context.Context, windowsjoin.Options, []byte) (windowsjoin.Result, error) {
			t.Fatal("join ran after cancellation")
			return windowsjoin.Result{}, nil
		},
		func(io.Writer) ([]byte, error) {
			cancel()
			return secret, nil
		})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "after reading join password:") {
		t.Fatalf("got %v, want cancellation after reading the password", err)
	}
	if !bytes.Equal(secret, make([]byte, len(secret))) || output.Len() != 0 {
		t.Fatal("cancelled join retained input or emitted output")
	}
}

func TestWindowsJoinStatusDefaultOwnership(t *testing.T) {
	_, expected, err := windowsjoin.DefaultWindowsJoinPaths(windowsjoin.Options{})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	cmd := newWindowsJoinStatusCommand(func(_ context.Context, o windowsjoin.StatusOptions) (windowsjoin.LocalStatus, error) {
		called = true
		if o.OwnershipRecord != expected {
			t.Fatal("status did not select default provisioning ownership", o)
		}
		return windowsjoin.LocalStatus{SchemaVersion: 1, Status: "published_local"}, nil
	})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(nil)
	if err := cmd.Execute(); err != nil || !called {
		t.Fatal("default local status failed", err)
	}
}

func TestWindowsServiceCommandsAreRegistered(t *testing.T) {
	root := newControlCommand(nil)
	for _, name := range []string{"enable", "disable", "show", "restart", "status", "log"} {
		cmd, remaining, err := root.Find([]string{"service", name})
		if err != nil || len(remaining) != 0 || cmd.Name() != name || cmd.Flags().Lookup("name") == nil ||
			cmd.Flags().Lookup("json") == nil {
			t.Fatal("missing W15 command or common flags", name, err)
		}
	}
}

func TestWindowsEnableFlagsAndJSON(t *testing.T) {
	var output bytes.Buffer
	called := false
	cmd := newEnableCommand(func(_ context.Context, opts windowsinstall.Options) (windowsinstall.Result, error) {
		called = true
		if opts.Name != "adbind-fixture" || opts.Config != `C:\source config.yaml` || opts.Binary != `C:\source binary.exe` ||
			opts.Keytab != `C:\source.keytab` || opts.Principal != "HOST$@EXAMPLE.TEST" || opts.Timeout != 10*time.Second ||
			!opts.DryRun || !opts.Firewall || !opts.RequireReady || !opts.AcknowledgeAuthRaceRisk || !opts.AcknowledgePasswordCacheRisk {
			t.Fatal("enable flags did not reach the installer", opts)
		}
		return windowsinstall.Result{SchemaVersion: 1, DryRun: true}, nil
	})
	cmd.SetOut(&output)
	cmd.SetArgs([]string{
		"--name", "adbind-fixture", "--config", `C:\source config.yaml`, "--binary", `C:\source binary.exe`,
		"--keytab", `C:\source.keytab`, "--principal", "HOST$@EXAMPLE.TEST", "--timeout", "10s", "--dry-run",
		"--firewall", "--require-ready", "--acknowledge-auth-race-risk", "--acknowledge-password-cache-risk",
	})
	if err := cmd.Execute(); err != nil || !called {
		t.Fatal("enable command failed", err)
	}
	var result windowsinstall.Result
	if err := json.Unmarshal(output.Bytes(), &result); err != nil || result.SchemaVersion != 1 || !result.DryRun {
		t.Fatal("enable output is not schema-versioned JSON", err)
	}
}

func TestWindowsEnableRejectsArgumentsAndSurfacesFailure(t *testing.T) {
	cause := errors.New("installation failed")
	for _, args := range [][]string{nil, {"unexpected"}} {
		called := false
		cmd := newEnableCommand(func(context.Context, windowsinstall.Options) (windowsinstall.Result, error) {
			called = true
			return windowsinstall.Result{}, cause
		})
		var output bytes.Buffer
		cmd.SetOut(&output)
		cmd.SetErr(io.Discard)
		cmd.SetArgs(args)
		err := cmd.Execute()
		if len(args) == 0 {
			if !called || !errors.Is(err, cause) || strings.Contains(output.String(), `"schema_version"`) {
				t.Fatal("installation failure became success-shaped output", err)
			}
		} else if called || err == nil {
			t.Fatal("unexpected positional argument reached the installer", err)
		}
	}
}

func TestWindowsJoinOperatorOrderingAndSecretClearing(t *testing.T) {
	for _, kind := range []string{"success", "gate", "validation", "password", "cancelled", "cancelled validation", "cancelled input", "recovery", "false success", "empty result", "output failure"} {
		t.Run(kind, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			secret := []byte(" authority secret ")
			var events []string
			cmd := newWindowsJoinOperatorCommand(
				func(_ windowsjoin.Options) (windowsjoin.Plan, error) {
					events = append(events, "validate")
					if kind == "validation" {
						return windowsjoin.Plan{}, errors.New("invalid options")
					}
					if kind == "cancelled validation" {
						cancel()
					}
					return windowsjoin.Plan{}, nil
				},
				func() error {
					events = append(events, "gate")
					if kind == "gate" {
						return windowsjoin.ErrUnqualified
					}
					return nil
				},
				func(actual context.Context, _ windowsjoin.Options, password []byte) (windowsjoin.Result, error) {
					events = append(events, "run")
					if actual != ctx || !bytes.Equal(password, secret) {
						t.Fatal("authority/context did not reach runner")
					}
					if kind == "empty result" {
						return windowsjoin.Result{}, nil
					}
					if kind == "recovery" {
						return windowsjoin.Result{SchemaVersion: 1, Status: "recovery_required"}, windowsjoin.ErrRecoveryRequired
					}
					if kind == "false success" {
						return windowsjoin.Result{SchemaVersion: 1, Status: "failed"}, nil
					}
					return windowsjoin.Result{SchemaVersion: 1, Status: "published"}, nil
				},
				func(io.Writer) ([]byte, error) {
					events = append(events, "password")
					if kind == "password" {
						return secret, errors.New("secure input failed")
					}
					if kind == "cancelled input" {
						cancel()
					}
					return secret, nil
				})
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetErr(io.Discard)
			if kind == "output failure" {
				cmd.SetOut(joinErrorWriter{})
			}
			cmd.SetArgs(nil)
			if kind == "cancelled" {
				cancel()
			}
			err := cmd.ExecuteContext(ctx)
			if kind == "success" {
				if err != nil || !strings.Contains(output.String(), `"status":"published"`) {
					t.Fatal("verified result not output", err)
				}
			} else if err == nil {
				t.Fatal("failure hidden")
			}
			want := "gate,validate,password,run"
			switch kind {
			case "gate":
				want = "gate"
			case "validation", "cancelled validation":
				want = "gate,validate"
			case "password", "cancelled input":
				want = "gate,validate,password"
			case "cancelled":
				want = ""
			}
			if strings.Join(events, ",") != want {
				t.Fatal("incorrect operation order", events, want)
			}
			if strings.Contains(want, "password") && len(bytes.Trim(secret, "\x00")) != 0 {
				t.Fatal("authority password retained after command")
			}
			if kind == "recovery" && (!errors.Is(err, windowsjoin.ErrRecoveryRequired) ||
				!strings.Contains(output.String(), `"status":"recovery_required"`)) {
				t.Fatal("nonzero recovery lost its structured result", err)
			}
			if strings.Contains(output.String(), "authority secret") {
				t.Fatal("secret output")
			}
		})
	}
}

type joinErrorWriter struct{}

func (joinErrorWriter) Write([]byte) (int, error) { return 0, errors.New("output unavailable") }

func TestWindowsJoinAllLiveModesRemainGated(t *testing.T) {
	for _, flags := range [][]string{
		nil,
		{"--rotate", "--acknowledge-account-change"},
		{"--adopt-existing", "--acknowledge-account-change"},
		{"--resume", strings.Repeat("a", 32)},
	} {
		var out, diagnostics bytes.Buffer
		cmd := newWindowsJoinCommand(nil, func(windowsjoin.Options) (windowsjoin.Plan, error) {
			t.Fatal("production gate allowed validation or input")
			return windowsjoin.Plan{}, nil
		})
		cmd.SetOut(&out)
		cmd.SetErr(&diagnostics)
		cmd.SetArgs(flags)
		if err := cmd.Execute(); !errors.Is(err, windowsjoin.ErrUnqualified) || out.Len() != 0 ||
			strings.Contains(diagnostics.String(), "Delegated AD authority password") {
			t.Fatal("live mode bypassed gate or emitted usable output", flags, err)
		}
	}
}

func TestWindowsJoinStatusCommand(t *testing.T) {
	for _, kind := range []string{"valid", "recovery", "invalid", "empty", "output failure", "argument"} {
		t.Run(kind, func(t *testing.T) {
			called := false
			cmd := newWindowsJoinStatusCommand(func(_ context.Context, opts windowsjoin.StatusOptions) (windowsjoin.LocalStatus, error) {
				called = true
				if opts.OwnershipRecord != `C:\Private\ownership.json` ||
					opts.OperationID != strings.Repeat("a", 32) || opts.Timeout != 5*time.Second {
					t.Fatal("status options lost", opts)
				}
				if kind == "invalid" {
					return windowsjoin.LocalStatus{}, errors.New("invalid protected evidence")
				}
				if kind == "empty" {
					return windowsjoin.LocalStatus{}, nil
				}
				view := windowsjoin.LocalStatus{
					SchemaVersion: 1, Status: "published_local",
					ReadOnly: true, RemoteState: "not_checked", LiveJoin: "unqualified",
				}
				if kind == "recovery" {
					view.Status = "recovery_required"
					return view, windowsjoin.ErrRecoveryRequired
				}
				return view, nil
			})
			args := []string{
				"--ownership-record", `C:\Private\ownership.json`,
				"--operation-id", strings.Repeat("a", 32), "--timeout", "5s", "--json",
			}
			if kind == "argument" {
				args = append(args, "unexpected")
			}
			var output bytes.Buffer
			cmd.SetOut(&output)
			cmd.SetErr(io.Discard)
			if kind == "output failure" {
				cmd.SetOut(joinErrorWriter{})
			}
			cmd.SetArgs(args)
			err := cmd.Execute()
			if kind == "valid" {
				var view windowsjoin.LocalStatus
				if err != nil || json.Unmarshal(output.Bytes(), &view) != nil || !view.ReadOnly || view.RemoteState != "not_checked" {
					t.Fatal("read-only status output invalid", err)
				}
			} else if err == nil {
				t.Fatal("status failure hidden")
			}
			if kind == "argument" && called {
				t.Fatal("positional argument reached inspection")
			}
			if kind == "recovery" && (!errors.Is(err, windowsjoin.ErrRecoveryRequired) ||
				!strings.Contains(output.String(), `"status":"recovery_required"`)) {
				t.Fatal("status recovery output/exit missing", err)
			}
			if (kind == "invalid" || kind == "empty") && output.Len() != 0 {
				t.Fatal("invalid evidence produced success-shaped output")
			}
		})
	}
	root := newControlCommand(nil)
	cmd, remaining, err := root.Find([]string{"join", "status"})
	if err != nil || len(remaining) != 0 || cmd.Name() != "status" {
		t.Fatal("join status is not registered")
	}
	for _, flag := range []string{"user", "password", "account", "resume", "rotate", "dry-run", "tls-ca"} {
		if cmd.Flags().Lookup(flag) != nil {
			t.Fatal("inspection exposed mutation/authority flags", flag)
		}
	}
}
