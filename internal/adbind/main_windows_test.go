package adbind

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/otuschhoff/adbind/internal/winfixture"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func foregroundFixture(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	path := filepath.Join(root, "config.yaml")
	if err := os.WriteFile(path, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, filepath.Join(root, "state")
}

func TestUnprovisionedForegroundAndNonSCMStartup(t *testing.T) {
	path, state := foregroundFixture(t)
	for _, args := range [][]string{{"--config", path, "--state-dir", state}, {"--service"}, {"--service", "--platform-check"}} {
		cmd := newWindowsCommand(nil, "dev")
		cmd.SetArgs(args)
		cmd.SetOut(io.Discard)
		err := cmd.Execute()
		if err == nil || args[0] == "--service" && !strings.Contains(err.Error(), "SCM-launched") {
			t.Fatal("unprovisioned/non-SCM runtime activated", args, err)
		}
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("synthetic output failure") }

func TestForegroundFailureAndCancellationReleaseResources(t *testing.T) {
	path, state := foregroundFixture(t)
	cfg, err := config.LoadConfigPlan(nil, path)
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if runPlatformCheckErr := runQualification(cancelled, nil, state, cfg, io.Discard, defaultWindowsServiceName, false); !errors.Is(runPlatformCheckErr, context.Canceled) {
		t.Fatal("pre-cancelled startup was accepted", runPlatformCheckErr)
	}
	if _, statErr := os.Stat(state); !os.IsNotExist(statErr) {
		t.Fatal("pre-cancelled startup created state", statErr)
	}
	if runPlatformCheckErr := runQualification(context.Background(), nil, state, cfg, failingWriter{}, defaultWindowsServiceName, false); runPlatformCheckErr == nil || !strings.Contains(runPlatformCheckErr.Error(), "synthetic output failure") {
		t.Fatal("output failure ignored", runPlatformCheckErr)
	}
	owner, err := windowsplatform.OpenState(state)
	if err != nil {
		t.Fatal("failed startup retained state handles", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsForegroundHelper(t *testing.T) {
	if os.Getenv("ADBIND_W02_HELPER") != "1" {
		return
	}
	cmd := newWindowsCommand(nil, "dev")
	cmd.SetArgs([]string{"--platform-check", "--config", os.Getenv("ADBIND_W02_CONFIG"), "--state-dir", os.Getenv("ADBIND_W02_STATE")})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
}

func TestNativeForegroundCtrlCAndCrossProcessDuplicateRejection(t *testing.T) {
	path, state := foregroundFixture(t)
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The optional external mode takes an absolute local path to an approved adbind.exe build.
	binary := os.Getenv("ADBIND_W02_BINARY")
	if binary != "" {
		if executableErr := winfixture.Executable(binary, "adbind"); executableErr != nil {
			t.Fatal(executableErr)
		}
		for _, operand := range []string{path, state} {
			if pathErr := winfixture.LocalPath(operand); pathErr != nil {
				t.Fatal(pathErr)
			}
		}
	}
	logRoot, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := logRoot.Close(); closeErr != nil {
			t.Errorf("close log directory: %v", closeErr)
		}
	}()
	const output = "foreground.log"
	file, err := logRoot.OpenFile(output, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			t.Errorf("close file: %v", closeErr)
		}
	}()
	env := append(os.Environ(), "ADBIND_W02_HELPER=1", "ADBIND_W02_CONFIG="+path, "ADBIND_W02_STATE="+state)
	foregroundCommand := func(ctx context.Context) *exec.Cmd {
		var cmd *exec.Cmd
		if binary != "" {
			// #nosec G204 G702 -- Approved local adbind build and validated fixture paths; fixed options.
			cmd = exec.CommandContext(ctx, binary, "--platform-check", "--config", path, "--state-dir", state)
		} else {
			// #nosec G204 -- Re-execute only the current test binary with a fixed selector.
			cmd = exec.CommandContext(ctx, executable, "-test.run=^TestWindowsForegroundHelper$")
		}
		cmd.Env = env
		return cmd
	}
	child := foregroundCommand(context.Background())
	child.Stdout, child.Stderr = file, file
	child.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_CONSOLE}
	if childStartErr := child.Start(); childStartErr != nil {
		t.Fatal(childStartErr)
	}
	done := make(chan error, 1)
	go func() { done <- child.Wait() }()
	finished := false
	defer func() {
		if finished {
			return
		}
		if processKillErr := child.Process.Kill(); processKillErr != nil {
			t.Error(processKillErr)
		}
		var exitErr *exec.ExitError // A killed helper is expected to exit unsuccessfully.
		if waitErr := <-done; waitErr != nil && !errors.As(waitErr, &exitErr) {
			t.Errorf("wait for foreground helper during cleanup: %v", waitErr)
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		body, readFileErr := logRoot.ReadFile(output)
		if readFileErr != nil {
			t.Fatal(readFileErr)
		}
		if bytes.Contains(body, []byte("readiness=unavailable")) {
			break
		}
		select {
		case doneErr := <-done:
			finished = true
			t.Fatalf("foreground exited before readiness metadata: %v: %s", doneErr, body)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("foreground initialization exceeded 10s: %s", body)
		}
		time.Sleep(20 * time.Millisecond)
	}
	duplicateCtx, cancelDuplicate := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelDuplicate()
	duplicate := foregroundCommand(duplicateCtx)
	body, err := duplicate.CombinedOutput()
	if err == nil || !bytes.Contains(body, []byte("another adbind process owns")) {
		t.Fatalf("cross-process duplicate accepted: %v: %s", err, body)
	}
	started := time.Now()
	signalForegroundCtrlC(t, child.Process.Pid)
	select {
	case doneErr := <-done:
		finished = true
		if doneErr != nil {
			t.Fatal("foreground Ctrl+C failed", doneErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("foreground Ctrl+C exceeded 5s")
	}
	t.Logf("native Ctrl+C shutdown: %s", time.Since(started))
	owner, err := windowsplatform.OpenState(state)
	if err != nil {
		t.Fatal("Ctrl+C leaked state/instance handles", err)
	}
	if ownerCloseErr := owner.Close(); ownerCloseErr != nil {
		t.Fatal(ownerCloseErr)
	}
	body, err = logRoot.ReadFile(output)
	if err != nil || !bytes.Contains(body, []byte("state handles released")) {
		t.Fatal("shutdown did not report released resources", err)
	}
}

func signalForegroundCtrlC(t *testing.T, pid int) {
	t.Helper()
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	free := kernel.NewProc("FreeConsole")
	attach := kernel.NewProc("AttachConsole")
	control := kernel.NewProc("SetConsoleCtrlHandler")
	event := kernel.NewProc("GenerateConsoleCtrlEvent")
	if ok, _, err := free.Call(); ok == 0 && !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
		t.Fatal("detach test harness console", err)
	}
	if ok, _, err := attach.Call(uintptr(pid)); ok == 0 {
		t.Fatal("attach dedicated child console", err)
	}
	t.Cleanup(func() {
		if ok, _, err := free.Call(); ok == 0 {
			t.Errorf("free console control handler: %v", err)
		}
	})
	if ok, _, err := control.Call(0, 1); ok == 0 {
		t.Fatal("protect test harness from Ctrl+C", err)
	}
	t.Cleanup(func() {
		if ok, _, err := control.Call(0, 0); ok == 0 {
			t.Errorf("reset console control handler: %v", err)
		}
	})
	if ok, _, err := event.Call(windows.CTRL_C_EVENT, 0); ok == 0 {
		t.Fatal("send native Ctrl+C", err)
	}
}
