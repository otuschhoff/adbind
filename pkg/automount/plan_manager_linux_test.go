//go:build linux

package automount

import (
	"errors"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestPlanManagerWireNeverSubscribesLoadsOrMutates(t *testing.T) {
	_, fixture := privateInspectionBus(t)
	fixture.mu.Lock()
	fixture.listed[0].ActiveState = "active"
	fixture.listed[0].SubState = "waiting"
	fixture.listed[0].JobID = 17
	fixture.mu.Unlock()
	manager, err := openPlanManagerSocket(t.Context(), fixture.socket)
	if err != nil {
		t.Fatal(err)
	}

	defer closeAutomountFixture(t, manager)
	if _, inspectErr := manager.Inspect(t.Context()); inspectErr != nil {
		t.Fatal(inspectErr)
	}
	observed, err := manager.Observe(t.Context(), []string{"srv-team.automount", "srv-team.mount"}, false)
	if err != nil || len(observed) != 2 || observed[0].JobID != 17 || observed[1].LoadState != "not-found" {
		t.Fatal(observed, err)
	}
	if _, err := manager.Observe(t.Context(), []string{"srv-team.mount"}, true); !errors.Is(err, ErrUnsupported) {
		t.Fatal("plan loaded absent unit", err)
	}
	if err := manager.Reload(t.Context()); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	if err := manager.StartAutomount(t.Context(), "srv-team.automount"); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	if err := manager.StopAutomount(t.Context(), "srv-team.automount"); !errors.Is(err, ErrUnsupported) {
		t.Fatal(err)
	}
	fixture.mu.Lock()
	defer fixture.mu.Unlock()
	for _, call := range fixture.calls {
		if call != "ListUnits" && !strings.HasPrefix(call, "Get:") && !strings.HasPrefix(call, "GetAll:") {
			t.Fatal("plan mutated manager", fixture.calls)
		}
	}
}

func TestPlanManagerObserveRedactsManagerDiagnostic(t *testing.T) {
	_, fixture := privateInspectionBus(t)
	manager, err := openPlanManagerSocket(t.Context(), fixture.socket)
	if err != nil {
		t.Fatal(err)
	}
	defer closeAutomountFixture(t, manager)
	fixture.mu.Lock()
	fixture.deny = true
	fixture.mu.Unlock()

	units, err := manager.Observe(t.Context(), []string{"srv-team.mount"}, false)
	var denied dbus.Error
	if units != nil || !errors.As(err, &denied) || denied.Name != "org.freedesktop.DBus.Error.AccessDenied" {
		t.Fatalf("expected no observations and a classifiable D-Bus denial; got %v, %v", units, err)
	}
	if !strings.Contains(err.Error(), "list systemd units") || strings.Contains(err.Error(), "private diagnostic") {
		t.Errorf("unsafe or uninformative planning error: %v", err)
	}
}
