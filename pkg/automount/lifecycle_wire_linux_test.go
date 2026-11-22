//go:build linux

package automount

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

func (f *inspectionBusFixture) Subscribe() *dbus.Error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "Subscribe")
	return nil
}

func (f *inspectionBusFixture) Reload() *dbus.Error {
	f.mu.Lock()
	f.calls = append(f.calls, "Reload")
	delay, deny := f.reloadDelay, f.deny
	f.mu.Unlock()
	if delay != 0 {
		time.Sleep(delay)
	}
	if deny {
		return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []interface{}{"private reload diagnostic"})
	}
	return nil
}

func (f *inspectionBusFixture) LoadUnit(name string) (dbus.ObjectPath, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "LoadUnit:"+name)
	for _, u := range f.listed {
		if u.Name == name {
			return u.Path, nil
		}
	}
	return "/", dbus.NewError("org.freedesktop.systemd1.NoSuchUnit", []interface{}{"private load diagnostic"})
}

func (f *inspectionBusFixture) StartUnit(name, mode string) (dbus.ObjectPath, *dbus.Error) {
	return f.lifecycleJob(name, mode, true)
}

func (f *inspectionBusFixture) StopUnit(name, mode string) (dbus.ObjectPath, *dbus.Error) {
	return f.lifecycleJob(name, mode, false)
}

func (f *inspectionBusFixture) lifecycleJob(name, mode string, start bool) (dbus.ObjectPath, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	verb := "StopUnit"
	if start {
		verb = "StartUnit"
	}
	f.calls = append(f.calls, verb+":"+name)
	f.modes = append(f.modes, mode)
	if f.deny {
		return "/", dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []interface{}{"private job diagnostic"})
	}
	p := dbus.ObjectPath("/org/freedesktop/systemd1/job/7")
	if f.emitJobs {
		// Send completion before returning the job path, exercising the client's
		// registration race rather than a delayed, easy-to-observe completion.
		if err := f.bus.Emit(systemdManagerPath, systemdManagerInterface+".JobRemoved", uint32(7), p, name, f.jobResult); err != nil {
			return "/", dbus.NewError("org.freedesktop.DBus.Error.Failed", []interface{}{"emit failed"})
		}
	}
	return p, nil
}

func lifecycleWireFixture(t *testing.T) (LifecycleManager, *inspectionBusFixture) {
	t.Helper()
	_, f := privateInspectionBus(t)
	f.mu.Lock()
	f.properties["ActiveState"] = dbus.MakeVariant("inactive")
	f.properties["SubState"] = dbus.MakeVariant("dead")
	f.properties["Job"] = dbus.MakeVariant(struct {
		ID   uint32
		Path dbus.ObjectPath
	}{0, "/"})
	f.properties["Where"] = dbus.MakeVariant("/srv/team")
	f.properties["DirectoryMode"] = dbus.MakeVariant(uint32(0o755))
	f.properties["TimeoutIdleUSec"] = dbus.MakeVariant(uint64(123000000))
	f.properties["DropInPaths"] = dbus.MakeVariant([]string{})
	f.mu.Unlock()
	m, err := openLifecycleBus(t.Context(), f.socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	return m, f
}

func TestLifecycleWireEarlyJobsPropertiesReloadAndMountRefusal(t *testing.T) {
	m, f := lifecycleWireFixture(t)
	if view, err := m.Inspect(t.Context()); err != nil || len(view.Units) != 1 {
		t.Fatal("lifecycle read-only inspection failed", view, err)
	}
	for i := 0; i < 20; i++ {
		if err := m.StartAutomount(t.Context(), "srv-team.automount"); err != nil {
			t.Fatal("early completion lost", err)
		}
		if err := m.StopAutomount(t.Context(), "srv-team.automount"); err != nil {
			t.Fatal("early stop completion lost", err)
		}
	}
	if err := m.Reload(t.Context()); err != nil {
		t.Fatal(err)
	}
	units, err := m.Observe(t.Context(), []string{"srv-team.automount", "srv-absent.mount"}, false)
	if err != nil || len(units) != 2 {
		t.Fatal(units, err)
	}
	var auto UnitObservation
	for _, u := range units {
		if u.Name == "srv-team.automount" {
			auto = u
		} else if u.LoadState != "not-found" {
			t.Fatal(u)
		}
	}
	if auto.Where != "/srv/team" || auto.IdleUSec != 123000000 || auto.DirectoryMode != 0o755 || auto.JobID != 0 {
		t.Fatal("wire properties misdecoded", auto)
	}
	if _, err := m.Observe(t.Context(), []string{"srv-team.automount"}, true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"srv-team.mount", "bad.service", "bad@.automount"} {
		if err := m.StartAutomount(t.Context(), name); !errors.Is(err, ErrPolicy) {
			t.Fatal("mount/noncanonical job accepted", name, err)
		}
		if err := m.StopAutomount(t.Context(), name); !errors.Is(err, ErrPolicy) {
			t.Fatal("mount/noncanonical stop accepted", name, err)
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(f.calls, "Subscribe") || !slices.Contains(f.calls, "Reload") || !slices.Contains(f.calls, "LoadUnit:srv-team.automount") {
		t.Fatal(f.calls)
	}
	for _, mode := range f.modes {
		if mode != "fail" {
			t.Fatal("queued jobs could be replaced", mode)
		}
	}
}

func TestLifecycleWireMountProperties(t *testing.T) {
	m, f := lifecycleWireFixture(t)
	object := dbus.ObjectPath("/org/freedesktop/systemd1/unit/srv_2dteam_2emount")
	f.mu.Lock()
	paths, ok := f.unitPaths.Value().([]string)
	if !ok || len(paths) == 0 {
		f.mu.Unlock()
		t.Fatal("fixture has invalid unit paths")
	}
	f.listed = append(f.listed, systemdListedUnit{Name: "srv-team.mount", LoadState: "loaded", Path: object, JobPath: "/"})
	f.properties["FragmentPath"] = dbus.MakeVariant(paths[0] + "/srv-team.mount")
	f.properties["What"] = dbus.MakeVariant("host:/export")
	f.properties["Type"] = dbus.MakeVariant("nfs")
	f.properties["Options"] = dbus.MakeVariant("ro,vers=4")
	f.properties["TimeoutUSec"] = dbus.MakeVariant(uint64(456000000))
	f.mu.Unlock()
	if err := f.bus.Export(f, object, propertiesInterface); err != nil {
		t.Fatal(err)
	}
	units, err := m.Observe(t.Context(), []string{"srv-team.mount"}, true)
	if err != nil || len(units) != 1 {
		t.Fatal(units, err)
	}
	u := units[0]
	if u.What != "host:/export" || u.Type != "nfs" || u.Options != "ro,vers=4" || u.TimeoutUSec != 456000000 || u.Where != "/srv/team" {
		t.Fatal("native mount properties misdecoded", u)
	}
}

func TestLifecycleWireFailedJobsAndDeadline(t *testing.T) {
	for _, result := range []string{"failed", "canceled", "timeout", "dependency", "skipped", "unknown"} {
		t.Run(result, func(t *testing.T) {
			m, f := lifecycleWireFixture(t)
			f.mu.Lock()
			f.jobResult = result
			f.mu.Unlock()
			if err := m.StartAutomount(t.Context(), "srv-team.automount"); !errors.Is(err, ErrJobFailed) {
				t.Fatal("job submission treated as success", err)
			}
		})
	}
	m, f := lifecycleWireFixture(t)
	f.mu.Lock()
	f.emitJobs = false
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Millisecond)
	defer cancel()
	if err := m.StartAutomount(ctx, "srv-team.automount"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("missing job completion not bounded", err)
	}
	f.mu.Lock()
	f.deny = true
	f.mu.Unlock()
	if err := m.Reload(t.Context()); err == nil || strings.Contains(err.Error(), "private") {
		t.Fatal("reload failure lost/disclosed", err)
	}
}

func TestLifecycleWireManagerOwnerLoss(t *testing.T) {
	m, f := lifecycleWireFixture(t)
	f.mu.Lock()
	f.emitJobs = false
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	released := make(chan error, 1)
	go func() {
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			released <- ctx.Err()
			return
		}
		_, err := f.bus.ReleaseName(systemdBusName)
		released <- err
	}()
	start := time.Now()
	if err := m.StartAutomount(ctx, "srv-team.automount"); err == nil || errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 500*time.Millisecond {
		t.Fatal("manager restart not distinguished from job completion", err)
	}
	if err := <-released; err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleWireReloadTimeout(t *testing.T) {
	m, f := lifecycleWireFixture(t)
	f.mu.Lock()
	f.reloadDelay = 100 * time.Millisecond
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := m.Reload(ctx); !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > time.Second {
		t.Fatal("reload not bounded", err)
	}
}

func TestLifecycleWireUnrelatedSenderCannotCompleteJob(t *testing.T) {
	m, f := lifecycleWireFixture(t)
	f.mu.Lock()
	f.emitJobs = false
	f.mu.Unlock()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	native, ok := m.(*nativeLifecycleManager)
	if !ok {
		t.Fatalf("unexpected lifecycle manager %T", m)
	}
	sent := make(chan error, 1)
	go func() {
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			sent <- ctx.Err()
			return
		}
		sent <- native.buses[0].Emit(systemdManagerPath, systemdManagerInterface+".JobRemoved",
			uint32(7), dbus.ObjectPath("/org/freedesktop/systemd1/job/7"), "srv-team.automount", "done")
	}()
	if err := m.StartAutomount(ctx, "srv-team.automount"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("unrelated sender forged successful job", err)
	}
	if err := <-sent; err != nil {
		t.Fatal(err)
	}
}

func TestLifecycleWireMalformedPropertiesAndBusLoss(t *testing.T) {
	for _, key := range []string{"Job", "ActiveState", "DirectoryMode", "TimeoutIdleUSec", "Where"} {
		t.Run(key, func(t *testing.T) {
			m, f := lifecycleWireFixture(t)
			f.mu.Lock()
			delete(f.properties, key)
			f.mu.Unlock()
			if _, err := m.Observe(t.Context(), []string{"srv-team.automount"}, false); err == nil {
				t.Fatal("missing effective property accepted", key)
			}
		})
	}
	m, f := lifecycleWireFixture(t)
	f.mu.Lock()
	f.emitJobs = false
	f.mu.Unlock()
	native, ok := m.(*nativeLifecycleManager)
	if !ok {
		t.Fatalf("unexpected lifecycle manager %T", m)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := native.buses[1].Close(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := m.StartAutomount(ctx, "srv-team.automount"); err == nil || time.Since(start) > 500*time.Millisecond {
		t.Fatal("bus loss did not terminate waiting job", err)
	}
}
