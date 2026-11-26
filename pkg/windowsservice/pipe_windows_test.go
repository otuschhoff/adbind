package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func TestNativePipeOwnerConcurrentShutdownReleasesResources(t *testing.T) {
	for _, connected := range []bool{false, true} {
		name := "pending-accept"
		if connected {
			name = "connected-idle-client"
		}
		t.Run(name, func(t *testing.T) {
			opts := Options{
				Name:           fmt.Sprintf("adbind-close-%d-%d", os.Getpid(), time.Now().UnixNano()),
				StateDirectory: filepath.Join(t.TempDir(), "state"),
			}
			r := &runtimeOwner{opts: opts, cancel: func() {}}
			resources, err := openPlatform(r)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := resources.Close(); closeErr != nil {
					t.Errorf("close fixture pipe owner: %v", closeErr)
				}
			})
			owner, ok := resources.(*pipeOwner)
			if !ok {
				t.Fatalf("openPlatform returned %T, want *pipeOwner", resources)
			}

			if connected {
				connectIdlePipeClient(t, opts.Name, owner)
			}

			const callers = 8
			start := make(chan struct{})
			results := make(chan error, callers)
			for range callers {
				go func() {
					<-start
					results <- owner.Close()
				}()
			}
			close(start)
			drain, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			for range callers {
				select {
				case resultErr := <-results:
					if resultErr != nil {
						t.Error(resultErr)
					}
				case <-drain.Done():
					t.Fatal("concurrent pipe shutdown did not join all callers", drain.Err())
				}
			}
			owner.mu.Lock()
			active := len(owner.active)
			owner.mu.Unlock()
			if active != 0 {
				t.Fatalf("shutdown retained %d connections", active)
			}
			select {
			case <-owner.done:
			default:
				t.Fatal("shutdown returned before publishing resource release")
			}
			reopened, err := openPlatform(r)
			if err != nil {
				t.Fatal("shutdown retained pipe or state ownership", err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func connectIdlePipeClient(t *testing.T, name string, owner *pipeOwner) {
	t.Helper()
	path, err := PipeName(name)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	client, err := winio.DialPipeAccessImpLevel(ctx, path,
		windows.FILE_GENERIC_READ|windows.FILE_WRITE_DATA, winio.PipeImpLevelIdentification)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := client.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			t.Errorf("close fixture control client: %v", closeErr)
		}
	})
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		owner.mu.Lock()
		active := len(owner.active)
		owner.mu.Unlock()
		if active == 1 {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("idle connection was not admitted", ctx.Err())
		case <-tick.C:
		}
	}
}

func TestNativeForegroundFactoryFailureReleasesResources(t *testing.T) {
	failure := errors.New("synthetic factory failure")
	for _, engineReturned := range []bool{false, true} {
		name := "before-engine"
		if engineReturned {
			name = "with-engine"
		}
		t.Run(name, func(t *testing.T) {
			opts := Options{
				Name:           fmt.Sprintf("adbind-fail-%d-%d", os.Getpid(), time.Now().UnixNano()),
				StateDirectory: filepath.Join(t.TempDir(), "state"),
			}
			closeCalls := 0
			engine := &testEngine{done: make(chan error), close: func(context.Context) error {
				closeCalls++
				return nil
			}}
			done := make(chan error, 1)
			go func() {
				done <- RunForeground(t.Context(), opts, func(context.Context) (Engine, error) {
					if engineReturned {
						return engine, failure
					}
					return nil, failure
				})
			}()
			select {
			case err := <-done:
				if !errors.Is(err, failure) {
					t.Fatal("startup failure lost its cause", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("failed startup did not release resources")
			}
			if engineReturned && closeCalls != 1 {
				t.Fatal("failed startup did not join its engine", closeCalls)
			}
			reopened, err := openPlatform(&runtimeOwner{opts: opts, cancel: func() {}})
			if err != nil {
				t.Fatal("failed startup retained pipe or state ownership", err)
			}
			if err := reopened.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestNativeForegroundPipeIdentityAuthorizationAndDuplicateOwners(t *testing.T) {
	root := t.TempDir()
	name := fmt.Sprintf("adbind-w13-fg-%d-%d", os.Getpid(), time.Now().UnixNano())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	done := make(chan error, 1)
	opts := Options{Name: name, StateDirectory: filepath.Join(root, "state")}
	factory := func(ctx context.Context) (Engine, error) {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("start foreground test engine: %w", err)
		}
		close(entered)
		return &testEngine{report: Report{Generation: 13}, done: make(chan error)}, nil
	}
	go func() { done <- RunForeground(ctx, opts, factory) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatal("foreground startup exceeded budget")
	}
	statusCtx, stopStatus := context.WithTimeout(ctx, 3*time.Second)
	defer stopStatus()
	var response Response
	var err error
	pid := windows.GetCurrentProcessId()
	for {
		response, err = Call(statusCtx, name, pid, Request{1, "status"})
		if err != nil || !response.OK || response.Status == nil {
			t.Fatal("authenticated local status failed", response, err)
		}
		if response.Status.ProcessState == "running" && response.Status.Generation == 13 {
			break
		}
		if response.Status.ProcessState != "starting" ||
			response.Status.Generation != 0 && response.Status.Generation != 13 {
			t.Fatalf("unexpected foreground startup status: %+v", response.Status)
		}
		select {
		case <-statusCtx.Done():
			t.Fatalf("foreground generation publication exceeded startup budget: %+v", response.Status)
		case <-time.After(20 * time.Millisecond):
		}
	}
	if response.Status.Readiness != "unavailable" {
		t.Fatalf("foreground running state conflated with readiness: %+v", response.Status)
	}
	if _, err := Call(context.Background(), name, pid^1, Request{1, "stop"}); err == nil {
		t.Fatal("untrusted server identity accepted")
	}
	duplicate := opts
	duplicate.Name = name + "-dup"
	if err := RunForeground(context.Background(), duplicate, func(context.Context) (Engine, error) { t.Fatal("duplicate entered factory"); return nil, nil }); err == nil {
		t.Fatal("duplicate state owner accepted")
	}
	duplicate = opts
	duplicate.StateDirectory = filepath.Join(root, "other")
	if err := RunForeground(context.Background(), duplicate, func(context.Context) (Engine, error) { t.Fatal("duplicate pipe entered factory"); return nil, nil }); err == nil {
		t.Fatal("duplicate pipe server accepted")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		response, err := Call(context.Background(), name, pid, Request{1, "stop"})
		if err != nil || response.OK || response.ErrorCode != "access_denied" {
			t.Fatal("unelevated mutation accepted", response, err)
		}
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("foreground drain exceeded budget")
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	if err := RunForeground(ctx, opts, factory); !errors.Is(err, context.Canceled) {
		t.Fatal("pre-canceled startup activated resources", err)
	}
}
