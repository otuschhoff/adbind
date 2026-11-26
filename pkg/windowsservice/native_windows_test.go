package windowsservice

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/otuschhoff/adbind/pkg/listeners"
)

var (
	helperName     = flag.String("adbind-w13-name", "", "Isolated native test service name")
	helperState    = flag.String("adbind-w13-state", "", "Isolated native test state")
	helperMode     = flag.String("adbind-w13-mode", "", "Isolated native engine mode")
	helperEndpoint = flag.String("adbind-w13-endpoint", "", "Isolated occupied endpoint")
)

type nativeEngine struct {
	supervisor *listeners.Supervisor
	done       chan error
	stall      bool
}

func (e *nativeEngine) Snapshot() Report {
	return Report{Generation: 13, Listeners: e.supervisor.Snapshot()}
}
func (e *nativeEngine) Done() <-chan error { return e.done }
func (e *nativeEngine) Close(ctx context.Context) error {
	if e.stall {
		<-ctx.Done()
		return ctx.Err()
	}
	return e.supervisor.Close()
}

func TestSCMProcess(t *testing.T) {
	if *helperName == "" {
		return
	}
	opts := Options{Name: *helperName, StateDirectory: *helperState, ShutdownTimeout: 200 * time.Millisecond}
	err := RunSCM(opts, func(ctx context.Context) (Engine, error) {
		if *helperMode == "slow-start" {
			select {
			case <-time.After(2200 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		address, err := netip.ParseAddrPort(*helperEndpoint)
		if err != nil {
			return nil, err
		}
		supervisor, err := listeners.Start(ctx, []listeners.Endpoint{{Service: "dns", Transport: "tcp", Enabled: true, Address: address}},
			func(_ context.Context, endpoint listeners.Endpoint) (listeners.Bound, error) {
				connection, listenErr := net.Listen("tcp", endpoint.Address.String())
				if listenErr == nil {
					return nil, errors.Join(errors.New("qualification endpoint unexpectedly became available"), connection.Close())
				}
				return nil, listenErr
			}, listeners.Options{})
		if err != nil {
			return nil, err
		}
		return &nativeEngine{supervisor: supervisor, done: make(chan error), stall: *helperMode == "stall"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func querySCM(service *mgr.Service) (svc.Status, error) {
	// SERVICE_STATUS_PROCESS consists of nine consecutive DWORDs.
	var buffer [9 * 4]byte
	var raw windows.SERVICE_STATUS_PROCESS
	var needed uint32
	if err := windows.QueryServiceStatusEx(service.Handle, windows.SC_STATUS_PROCESS_INFO,
		&buffer[0], uint32(len(buffer)), &needed); err != nil {
		return svc.Status{}, err
	}
	if _, err := binary.Decode(buffer[:], binary.LittleEndian, &raw); err != nil {
		return svc.Status{}, err
	}
	return svc.Status{
		State: svc.State(raw.CurrentState), Accepts: svc.Accepted(raw.ControlsAccepted),
		CheckPoint: raw.CheckPoint, WaitHint: raw.WaitHint, ProcessId: raw.ProcessId,
		Win32ExitCode: raw.Win32ExitCode, ServiceSpecificExitCode: raw.ServiceSpecificExitCode,
	}, nil
}

func waitSCM(t *testing.T, service *mgr.Service, state svc.State) svc.Status {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		status, err := querySCM(service)
		if err != nil {
			t.Fatal(err)
		}
		if status.State == state {
			return status
		}
		if time.Now().After(deadline) {
			t.Fatal("SCM state deadline", status, state)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNativeSCMStopRecoveryDuplicateAndDrain(t *testing.T) {
	if os.Getenv("ADBIND_SCM_TEST") != "1" {
		t.Skip("explicit elevated temporary SCM qualification consent required")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("native SCM tests require elevation")
	}
	manager, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if disconnectErr := manager.Disconnect(); disconnectErr != nil {
			t.Errorf("disconnect fixture SCM manager: %v", disconnectErr)
		}
	}()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := occupied.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("close occupied endpoint fixture: %v", closeErr)
		}
	}()
	root := t.TempDir()
	makeService := func(suffix, state, mode string) *mgr.Service {
		name := fmt.Sprintf("adbind-w13-%d-%d-%s", os.Getpid(), time.Now().UnixNano(), suffix)
		service, createServiceErr := manager.CreateService(name, executable, mgr.Config{StartType: mgr.StartManual},
			"-test.run=^TestSCMProcess$", "-adbind-w13-name="+name, "-adbind-w13-state="+state,
			"-adbind-w13-mode="+mode, "-adbind-w13-endpoint="+occupied.Addr().String())
		if createServiceErr != nil {
			t.Fatal(createServiceErr)
		}
		t.Cleanup(func() {
			deadline := time.Now().Add(15 * time.Second)
			stopped := false
			for time.Now().Before(deadline) {
				status, queryServiceErr := service.Query()
				if queryServiceErr != nil {
					t.Error("query temporary service for cleanup", name, queryServiceErr)
					break
				}
				if status.State == svc.Stopped {
					stopped = true
					break
				}
				if status.State == svc.Running {
					if _, stopServiceErr := service.Control(svc.Stop); stopServiceErr != nil {
						t.Error("stop temporary service", name, stopServiceErr)
						break
					}
				}
				time.Sleep(30 * time.Millisecond)
			}
			if !stopped {
				t.Error("temporary service did not stop for cleanup", name)
			} else if deleteServiceErr := service.Delete(); deleteServiceErr != nil {
				t.Error("temporary SCM cleanup", name, deleteServiceErr)
			}
			if closeServiceErr := service.Close(); closeServiceErr != nil {
				t.Error(closeServiceErr)
			}
		})
		return service
	}
	state := filepath.Join(root, "state")
	primary := makeService("primary", state, "slow-start")
	if recoveryActionsErr := primary.SetRecoveryActions([]mgr.RecoveryAction{{Type: mgr.ServiceRestart, Delay: time.Second}, {Type: mgr.NoAction}}, 60); recoveryActionsErr != nil {
		t.Fatal(recoveryActionsErr)
	}
	if startPrimaryErr := primary.Start(); startPrimaryErr != nil {
		t.Fatal(startPrimaryErr)
	}
	pending := waitSCM(t, primary, svc.StartPending)
	deadline := time.Now().Add(3 * time.Second)
	for (pending.WaitHint == 0 || pending.CheckPoint < 2) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
		pending, err = querySCM(primary)
		if err != nil {
			t.Fatal(err)
		}
	}
	if pending.CheckPoint < 2 || pending.WaitHint == 0 {
		t.Fatal("SCM startup did not publish checkpoints", pending)
	}
	running := waitSCM(t, primary, svc.Running)
	response, err := Call(context.Background(), primary.Name, running.ProcessId, Request{1, "status"})
	if err != nil || !response.OK || response.Status == nil || response.Status.Readiness != "unavailable" ||
		response.Status.Generation != 13 || len(response.Status.Listeners) != 1 {
		t.Fatal("SCM conflated running with readiness", response, err)
	}
	deadline = time.Now().Add(2 * time.Second)
	for response.Status.Listeners[0].RetryCount == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		response, err = Call(context.Background(), primary.Name, running.ProcessId, Request{1, "status"})
		if err != nil || response.Status == nil {
			t.Fatal(err)
		}
	}
	if response.Status.Listeners[0].RetryCount == 0 || response.Status.Listeners[0].NextRetry.IsZero() {
		t.Fatal("retry schedule missing")
	}
	duplicate := makeService("duplicate", state, "")
	if startDuplicateErr := duplicate.Start(); startDuplicateErr != nil {
		t.Fatal(startDuplicateErr)
	}
	stopped := waitSCM(t, duplicate, svc.Stopped)
	if stopped.ServiceSpecificExitCode == 0 {
		t.Fatal("duplicate instance started successfully", stopped)
	}
	process, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, running.ProcessId)
	if err != nil {
		t.Fatal(err)
	}
	err = windows.TerminateProcess(process, 23)
	closeErr := windows.CloseHandle(process)
	if err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		status, queryPrimaryErr := primary.Query()
		if queryPrimaryErr != nil {
			t.Fatal(queryPrimaryErr)
		}
		if status.State == svc.Running && status.ProcessId != running.ProcessId {
			running = status
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("SCM did not recover unexpected process failure", status)
		}
		time.Sleep(30 * time.Millisecond)
	}
	start := time.Now()
	response, err = Call(context.Background(), primary.Name, running.ProcessId, Request{1, "stop"})
	if err != nil || !response.OK {
		t.Fatal("authenticated stop failed", response, err)
	}
	waitSCM(t, primary, svc.Stopped)
	if time.Since(start) > 3*time.Second {
		t.Fatal("graceful stop exceeded bounded drain")
	}
	time.Sleep(1500 * time.Millisecond)
	if status, err := primary.Query(); err != nil || status.State != svc.Stopped {
		t.Fatal("graceful stop restarted service", status, err)
	}
	if err := duplicate.Start(); err != nil {
		t.Fatal("released state could not restart", err)
	}
	waitSCM(t, duplicate, svc.Running)
	if _, err := duplicate.Control(svc.Stop); err != nil {
		t.Fatal(err)
	}
	waitSCM(t, duplicate, svc.Stopped)
	stalled := makeService("drain", filepath.Join(root, "stall-state"), "stall")
	if err := stalled.Start(); err != nil {
		t.Fatal(err)
	}
	waitSCM(t, stalled, svc.Running)
	start = time.Now()
	if _, err := stalled.Control(svc.Stop); err != nil {
		t.Fatal(err)
	}
	stopped = waitSCM(t, stalled, svc.Stopped)
	if stopped.ServiceSpecificExitCode == 0 || time.Since(start) > 3*time.Second {
		t.Fatal("drain timeout reported success or hung", stopped)
	}
}
