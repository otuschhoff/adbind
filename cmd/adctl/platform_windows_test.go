package main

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
		{"spn", "list"}, {"spn", "del", "host/fixture"},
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

func TestWindowsJoinDryRunAndLiveGate(t *testing.T) {
	for _, dryRun := range []bool{false, true} {
		called := false
		cmd := newWindowsJoinCommand(func(o windowsjoin.Options) (windowsjoin.Plan, error) {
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
		args := []string{"--domain", "ad.example.com", "--account", "ADBW20T01$", "--server", "dc.ad.example.com",
			"--user", "delegate@ad.example.com", "--ou", "CN=Computers,DC=ad,DC=example,DC=com",
			"--keytab", `C:\Private\candidate.keytab`, "--ownership-record", `C:\Private\ownership.json`}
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

func TestWindowsServiceCommandsAreRegistered(t *testing.T) {
	root := newControlCommand()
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
	cmd.SetArgs([]string{"--name", "adbind-fixture", "--config", `C:\source config.yaml`, "--binary", `C:\source binary.exe`,
		"--keytab", `C:\source.keytab`, "--principal", "HOST$@EXAMPLE.TEST", "--timeout", "10s", "--dry-run",
		"--firewall", "--require-ready", "--acknowledge-auth-race-risk", "--acknowledge-password-cache-risk"})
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
