package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestNativeForegroundPipeIdentityAuthorizationAndDuplicateOwners(t *testing.T) {
	root := t.TempDir()
	name := fmt.Sprintf("adbind-w13-fg-%d-%d", os.Getpid(), time.Now().UnixNano())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered := make(chan struct{})
	done := make(chan error, 1)
	opts := Options{Name: name, StateDirectory: filepath.Join(root, "state")}
	factory := func(context.Context) (Engine, error) {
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
	for {
		response, err = Call(statusCtx, name, uint32(os.Getpid()), Request{1, "status"})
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
	if _, err := Call(context.Background(), name, uint32(os.Getpid()+1), Request{1, "stop"}); err == nil {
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
		response, err := Call(context.Background(), name, uint32(os.Getpid()), Request{1, "stop"})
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
