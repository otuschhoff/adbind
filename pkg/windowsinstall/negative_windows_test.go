package windowsinstall

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

func qualifyNativeNegativeInputs(t *testing.T, original Options, fixtureRoot, body string) {
	t.Helper()
	for _, kind := range []string{"dry-run", "wrong-principal", "corrupt-keytab", "deadline", "unreachable-kdc", "unowned-root", "reparse-root", "unrelated-service"} {
		t.Run(kind, func(t *testing.T) {
			opts := original
			opts.Name = nativeName(t)
			paths, err := instancePaths(opts.Name)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { nativeCleanup(t, opts.Name) })
			switch kind {
			case "dry-run":
				opts.DryRun = true
			case "wrong-principal":
				opts.Principal = "ABSENT-W14$@" + strings.ToUpper(*nativeDomain)
			case "corrupt-keytab":
				opts.Keytab = filepath.Join(fixtureRoot, "corrupt.keytab")
				if err := os.WriteFile(opts.Keytab, []byte("not a keytab"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "deadline":
				opts.Timeout = time.Nanosecond
			case "unreachable-kdc":
				opts.Config = filepath.Join(fixtureRoot, "unreachable.yaml")
				if err := os.WriteFile(opts.Config, []byte(body+"kerberos:\n  kdc_override: 127.0.0.1:1\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				opts.Timeout = 5 * time.Second
			case "unowned-root":
				if err := os.Mkdir(paths.DataDir, 0o700); err != nil {
					t.Fatal(err)
				}
			case "reparse-root":
				link, err := windows.UTF16PtrFromString(paths.DataDir)
				if err != nil {
					t.Fatal(err)
				}
				target, err := windows.UTF16PtrFromString(fixtureRoot)
				if err != nil {
					t.Fatal(err)
				}
				if err := windows.CreateSymbolicLink(link, target, windows.SYMBOLIC_LINK_FLAG_DIRECTORY); err != nil {
					t.Fatal(err)
				}
				defer func() {
					if err := os.Remove(paths.DataDir); err != nil {
						t.Error(err)
					}
				}()
				if err := removeCreatedDirectory(t.Context(), paths.DataDir); err == nil {
					t.Fatal("owned-root cleanup followed a hostile reparse point")
				}
			case "unrelated-service":
				manager, err := mgr.Connect()
				if err != nil {
					t.Fatal(err)
				}
				defer manager.Disconnect()
				service, err := manager.CreateService(opts.Name, opts.Binary, mgr.Config{StartType: mgr.StartManual, Description: "isolated unrelated W14 fixture"})
				if err != nil {
					t.Fatal(err)
				}
				defer service.Close()
				before, err := service.Config()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := enableNative(t.Context(), opts, paths, nil); err == nil || !strings.Contains(err.Error(), "unrelated existing service") {
					t.Fatal("unrelated service was not refused", err)
				}
				after, err := service.Config()
				if err != nil || !reflect.DeepEqual(before, after) {
					t.Fatal("unrelated service changed", err)
				}
				return
			}
			start := time.Now()
			result, err := enableNative(t.Context(), opts, paths, nil)
			if kind == "dry-run" {
				if err != nil || !result.DryRun || result.Plan == nil {
					t.Fatal("dry-run failed", err)
				}
			} else {
				if err == nil {
					t.Fatal("unsafe or unverifiable input was accepted")
				}
				var incomplete *RollbackError
				if errors.As(err, &incomplete) {
					t.Fatal("negative fixture did not fully roll back", err)
				}
				if kind == "deadline" && !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("deadline was not preserved", err)
				}
				if kind == "unreachable-kdc" && time.Since(start) > opts.Timeout+30*time.Second+500*time.Millisecond {
					t.Fatal("unreachable DC exceeded apply/rollback budget")
				}
			}
			if kind != "unowned-root" && kind != "reparse-root" {
				for _, path := range []string{paths.DataDir, paths.InstallDir} {
					if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
						t.Fatal("failed admission/dry-run left a managed root", path, err)
					}
				}
			}
		})
	}
}
