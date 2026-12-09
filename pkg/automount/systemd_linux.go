//go:build linux

package automount

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	systemdBusName                          = "org.freedesktop.systemd1"
	systemdManagerPath      dbus.ObjectPath = "/org/freedesktop/systemd1"
	systemdManagerInterface                 = "org.freedesktop.systemd1.Manager"
	propertiesInterface                     = "org.freedesktop.DBus.Properties"
)

type systemdListedUnit struct {
	Name, Description, LoadState, ActiveState, SubState, Following string
	Path                                                           dbus.ObjectPath
	JobID                                                          uint32
	JobType                                                        string
	JobPath                                                        dbus.ObjectPath
}

// ReadSystemd performs only Properties.Get/GetAll and ListUnits. It does not
// LoadUnit (even for absent units), reload, enable, start, stop or subscribe.
func ReadSystemd(ctx context.Context) (*SystemdView, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, &operationError{"begin systemd inspection", contextErr}
	}
	conn, err := connectInspectionBus(ctx, "/run/dbus/system_bus_socket")
	if err != nil {
		return nil, &operationError{"connect to systemd system bus", err}
	}
	view, readErr := readSystemdFromBus(ctx, conn)
	if err := errors.Join(readErr, conn.Close()); err != nil {
		return nil, err
	}
	return view, nil
}

// godbus's address-based dial does not apply context until after connecting.
// Dial the local Unix bus explicitly so the deadline includes dial and auth.
func connectInspectionBus(ctx context.Context, socket string) (*dbus.Conn, error) {
	transport, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, &operationError{"connect to systemd inspection bus", err}
	}
	conn, err := dbus.NewConn(transport)
	if err != nil {
		return nil, errors.Join(err, transport.Close())
	}
	context.AfterFunc(ctx, func() {
		if closeErr := conn.Close(); closeErr != nil {
			slog.DebugContext(ctx, "close canceled systemd inspection connection", "error", closeErr)
		}
	})
	err = conn.Auth([]dbus.Auth{dbus.AuthExternal(strconv.Itoa(os.Getuid()))})
	if err == nil {
		err = conn.Hello()
	}
	if err != nil {
		return nil, errors.Join(ctx.Err(), &operationError{"authenticate systemd inspection bus", err}, conn.Close())
	}
	return conn, nil
}

func readSystemdFromBus(ctx context.Context, conn *dbus.Conn) (*SystemdView, error) {
	manager := conn.Object(systemdBusName, systemdManagerPath)
	var paths dbus.Variant
	if err := manager.CallWithContext(ctx, propertiesInterface+".Get", 0, systemdManagerInterface, "UnitPath").Store(&paths); err != nil {
		return nil, &operationError{"read systemd UnitPath", err}
	}
	unitPaths, ok := paths.Value().([]string)
	if !ok || len(unitPaths) == 0 || len(unitPaths) > MaxUnitPaths {
		return nil, errors.New("invalid systemd UnitPath property")
	}
	view := &SystemdView{UnitPaths: unitPaths}
	budget := 0
	for _, p := range unitPaths {
		if !canonicalAbsolute(p) {
			return nil, errors.New("invalid systemd load path")
		}
		budget += len(p) + 16
	}
	units, err := inspectSystemdUnits(ctx, conn, manager, budget)
	if err != nil {
		return nil, err
	}
	view.Units = units
	return view, nil
}

func inspectSystemdUnits(ctx context.Context, conn *dbus.Conn, manager dbus.BusObject, budget int) ([]SystemdUnit, error) {
	var listed []systemdListedUnit
	if err := manager.CallWithContext(ctx, systemdManagerInterface+".ListUnits", 0).Store(&listed); err != nil {
		return nil, &operationError{"list loaded systemd units", err}
	}
	if len(listed) > MaxInspectionUnits {
		return nil, ErrLimit
	}
	var units []SystemdUnit
	for _, row := range listed {
		if err := ctx.Err(); err != nil {
			return nil, &operationError{"inspect listed systemd units", err}
		}
		if !strings.HasSuffix(row.Name, unitSuffixMount) && !strings.HasSuffix(row.Name, unitSuffixAutomount) {
			continue
		}
		u, err := inspectSystemdUnit(ctx, conn, row)
		if err != nil {
			return nil, err
		}
		budget += len(u.Name) + len(u.Where) + len(u.LoadState) + len(u.FragmentPath) + 128
		for _, d := range u.DropInPaths {
			budget += len(d) + 16
		}
		if budget > MaxSnapshotBytes {
			return nil, ErrLimit
		}
		units = append(units, u)
	}
	if err := ctx.Err(); err != nil {
		return nil, &operationError{"finish systemd inspection", err}
	}
	return units, nil
}

func inspectSystemdUnit(ctx context.Context, conn *dbus.Conn, row systemdListedUnit) (SystemdUnit, error) {
	_, suffix, valid := unitTarget(row.Name)
	if !valid || !row.Path.IsValid() {
		return SystemdUnit{}, errors.New("invalid systemd mount inventory")
	}
	obj := conn.Object(systemdBusName, row.Path)
	var properties map[string]dbus.Variant
	if err := obj.CallWithContext(ctx, propertiesInterface+".GetAll", 0, "org.freedesktop.systemd1.Unit").Store(&properties); err != nil {
		return SystemdUnit{}, &operationError{"read effective systemd unit properties", err}
	}
	fragment, fragmentOK := properties["FragmentPath"].Value().(string)
	load, loadOK := properties["LoadState"].Value().(string)
	dropins, dropinsOK := properties["DropInPaths"].Value().([]string)
	if !fragmentOK || !loadOK || !dropinsOK || len(dropins) > MaxInspectionEntries {
		return SystemdUnit{}, errors.New("invalid effective systemd unit properties")
	}
	u := SystemdUnit{Name: row.Name, LoadState: load, FragmentPath: fragment, DropInPaths: dropins}
	if load != unitLoadLoaded {
		return u, nil
	}
	var where dbus.Variant
	if err := obj.CallWithContext(ctx, propertiesInterface+".Get", 0, mountUnitInterface(suffix), "Where").Store(&where); err != nil {
		return SystemdUnit{}, &operationError{"read effective systemd mount target", err}
	}
	target, ok := where.Value().(string)
	if !ok || target == "" {
		return SystemdUnit{}, errors.New("invalid systemd mount target property")
	}
	u.Where = target
	return u, nil
}

func mountUnitInterface(suffix string) string {
	if suffix == unitSuffixAutomount {
		return "org.freedesktop.systemd1.Automount"
	}
	return "org.freedesktop.systemd1.Mount"
}
