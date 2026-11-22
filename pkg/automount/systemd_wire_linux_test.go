//go:build linux

package automount

import (
	"bufio"
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type inspectionBusFixture struct {
	mu          sync.Mutex
	unitPaths   dbus.Variant
	listed      []systemdListedUnit
	properties  map[string]dbus.Variant
	where       dbus.Variant
	deny        bool
	calls       []string
	bus         *dbus.Conn
	socket      string
	jobResult   string
	emitJobs    bool
	modes       []string
	reloadDelay time.Duration
}

func (f *inspectionBusFixture) ListUnits() ([]systemdListedUnit, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "ListUnits")
	if f.deny {
		return nil, dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []interface{}{"private diagnostic"})
	}
	return slices.Clone(f.listed), nil
}

func (f *inspectionBusFixture) Get(iface, name string) (dbus.Variant, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "Get:"+name)
	switch {
	case iface == systemdManagerInterface && name == "UnitPath":
		return f.unitPaths, nil
	case iface == "org.freedesktop.systemd1.Automount" && name == "Where":
		return f.where, nil
	default:
		return dbus.Variant{}, dbus.NewError("org.freedesktop.DBus.Error.UnknownProperty", []interface{}{"unexpected inspection"})
	}
}

func (f *inspectionBusFixture) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "GetAll:"+iface)
	properties := make(map[string]dbus.Variant, len(f.properties))
	for k, v := range f.properties {
		properties[k] = v
	}
	return properties, nil
}

func privateInspectionBus(t *testing.T) (*dbus.Conn, *inspectionBusFixture) {
	t.Helper()
	daemon, err := exec.LookPath("dbus-daemon")
	if err != nil {
		t.Skip("dbus-daemon unavailable for isolated D-Bus wire qualification")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, daemon, "--session", "--nofork", "--print-address=1")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Error(err)
		}
		if err := cmd.Wait(); err != nil {
			var exit *exec.ExitError
			if !errors.As(err, &exit) {
				t.Error(err)
			}
		}
	})
	scanner := bufio.NewScanner(out)
	if !scanner.Scan() {
		t.Fatal("private bus did not publish an address", scanner.Err())
	}
	address := scanner.Text()
	socket, _, found := strings.Cut(strings.TrimPrefix(address, "unix:path="), ",")
	if !strings.HasPrefix(address, "unix:path=") || !found {
		t.Fatal("private bus did not provide a local filesystem socket")
	}
	connect := func() *dbus.Conn {
		conn, err := connectInspectionBus(ctx, socket)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := conn.Close(); err != nil {
				t.Error(err)
			}
		})
		return conn
	}

	server := connect()
	if reply, err := server.RequestName(systemdBusName, dbus.NameFlagDoNotQueue); err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatal("private bus did not grant fake manager name", reply, err)
	}
	object := dbus.ObjectPath("/org/freedesktop/systemd1/unit/srv_2dteam_2eautomount")
	dir := t.TempDir()
	fixture := &inspectionBusFixture{
		bus: server, socket: socket, jobResult: "done", emitJobs: true,
		unitPaths: dbus.MakeVariant([]string{dir}),
		listed: []systemdListedUnit{
			{Name: "srv-team.automount", LoadState: "loaded", Path: object, JobPath: "/"},
			{Name: "unrelated.service", LoadState: "loaded", Path: "/org/freedesktop/systemd1/unit/unrelated_2eservice", JobPath: "/"},
		},
		properties: map[string]dbus.Variant{
			"LoadState": dbus.MakeVariant("loaded"), "FragmentPath": dbus.MakeVariant(dir + "/srv-team.automount"),
			"DropInPaths": dbus.MakeVariant([]string{"/other/prefix.conf"}),
		},
		where: dbus.MakeVariant("/srv/team"),
	}
	for _, export := range []struct {
		path  dbus.ObjectPath
		iface string
	}{
		{systemdManagerPath, systemdManagerInterface}, {systemdManagerPath, propertiesInterface}, {object, propertiesInterface},
	} {
		if err := server.Export(fixture, export.path, export.iface); err != nil {
			t.Fatal(err)
		}
	}
	return connect(), fixture
}

func TestReadSystemdDialAndAuthenticationDeadline(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "stalled-bus")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeAutomountFixture(t, listener) })
	done := make(chan error, 1)
	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			done <- acceptErr
			return
		}
		buf := make([]byte, 1024)
		for {
			if _, readErr := conn.Read(buf); readErr != nil {
				done <- conn.Close()
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	conn, err := connectInspectionBus(ctx, socket)
	if conn != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatal("authentication is not bounded by the caller deadline", conn, err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed-out inspection leaked its transport")
	}
	if conn, err := connectInspectionBus(ctx, socket); conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("expired dial did not honor context", conn, err)
	}
}

func TestReadSystemdPrivateBusWirePropertiesAndReadOnlyCalls(t *testing.T) {
	client, f := privateInspectionBus(t)
	got, err := readSystemdFromBus(t.Context(), client)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	paths, ok := f.unitPaths.Value().([]string)
	calls := slices.Clone(f.calls)
	f.mu.Unlock()
	if !ok || len(paths) == 0 {
		t.Fatal("fixture has invalid unit paths")
	}
	want := &SystemdView{UnitPaths: paths, Units: []SystemdUnit{{
		Name: "srv-team.automount", Where: "/srv/team", LoadState: "loaded",
		FragmentPath: paths[0] + "/srv-team.automount", DropInPaths: []string{"/other/prefix.conf"},
	}}}
	if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(calls, []string{"Get:UnitPath", "ListUnits", "GetAll:org.freedesktop.systemd1.Unit", "Get:Where"}) {
		t.Fatalf("wire property or read-only method contract failed: %+v, %v", got, calls)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := readSystemdFromBus(ctx, client); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("wire cancellation returned partial inventory", got, err)
	}
	if got, err := ReadSystemd(ctx); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("canceled production inspection contacted the host manager", got, err)
	}
}

func TestReadSystemdPrivateBusFailClosed(t *testing.T) {
	for _, test := range []struct {
		name string
		edit func(*inspectionBusFixture)
	}{
		{"wrong path type", func(f *inspectionBusFixture) { f.unitPaths = dbus.MakeVariant(uint32(42)) }},
		{"empty paths", func(f *inspectionBusFixture) { f.unitPaths = dbus.MakeVariant([]string{}) }},
		{"overlong paths", func(f *inspectionBusFixture) { f.unitPaths = dbus.MakeVariant(make([]string, MaxUnitPaths+1)) }},
		{"relative path", func(f *inspectionBusFixture) { f.unitPaths = dbus.MakeVariant([]string{"relative"}) }},
		{"denied", func(f *inspectionBusFixture) { f.deny = true }},
		{"missing fragment", func(f *inspectionBusFixture) { delete(f.properties, "FragmentPath") }},
		{"wrong dropin type", func(f *inspectionBusFixture) { f.properties["DropInPaths"] = dbus.MakeVariant("not a list") }},
		{"wrong load type", func(f *inspectionBusFixture) { f.properties["LoadState"] = dbus.MakeVariant(uint32(0)) }},
		{"wrong target type", func(f *inspectionBusFixture) { f.where = dbus.MakeVariant(uint32(0)) }},
		{"empty target", func(f *inspectionBusFixture) { f.where = dbus.MakeVariant("") }},
		{"invalid inventory name", func(f *inspectionBusFixture) { f.listed[0].Name = "bad@.automount" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			client, f := privateInspectionBus(t)
			f.mu.Lock()
			test.edit(f)
			f.mu.Unlock()
			got, err := readSystemdFromBus(t.Context(), client)
			if got != nil || err == nil || strings.Contains(err.Error(), "private diagnostic") {
				t.Fatal("invalid wire response/failure was accepted or disclosed", got, err)
			}
		})
	}
}
