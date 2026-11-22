//go:build linux

package automount

import (
	"context"
	"errors"

	"github.com/godbus/dbus/v5"
)

// Unlike the lifecycle adapter, planning never subscribes to manager events
// or sets up job listeners. Only loaded-unit enumeration/property reads occur.
type planManager struct {
	conn  *dbus.Conn
	owner string
}

func openPlanManager(ctx context.Context) (LifecycleManager, error) {
	return openPlanManagerSocket(ctx, "/run/dbus/system_bus_socket")
}

func openPlanManagerSocket(ctx context.Context, socket string) (*planManager, error) {
	conn, err := connectInspectionBus(ctx, socket)
	if err != nil {
		return nil, err
	}
	m := &planManager{conn: conn}
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, systemdBusName).Store(&m.owner); err != nil {
		return nil, &operationError{"resolve systemd manager bus owner", errors.Join(err, conn.Close())}
	}
	return m, nil
}

func (m *planManager) checkOwner(ctx context.Context) error {
	var owner string
	if err := m.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, systemdBusName).Store(&owner); err != nil {
		return &operationError{"verify systemd manager bus owner", err}
	}
	if owner != m.owner {
		return ErrConflict
	}
	return nil
}

func (m *planManager) Inspect(ctx context.Context) (*SystemdView, error) {
	if err := m.checkOwner(ctx); err != nil {
		return nil, err
	}
	view, err := readSystemdFromBus(ctx, m.conn)
	if err != nil {
		return nil, err
	}
	if err := m.checkOwner(ctx); err != nil {
		return nil, err
	}
	return view, nil
}

func (m *planManager) Observe(ctx context.Context, names []string, load bool) ([]UnitObservation, error) {
	if load {
		return nil, ErrUnsupported
	}
	if len(names) > 2*MaxMountPairs {
		return nil, ErrLimit
	}
	if err := m.checkOwner(ctx); err != nil {
		return nil, err
	}
	var listed []systemdListedUnit
	if err := m.conn.Object(m.owner, systemdManagerPath).CallWithContext(ctx, systemdManagerInterface+".ListUnits", 0).Store(&listed); err != nil {
		return nil, &operationError{"list systemd units for planning", err}
	}
	if len(listed) > MaxInspectionUnits {
		return nil, ErrLimit
	}
	wanted := make(map[string]bool, len(names))
	for _, name := range names {
		if _, _, valid := unitTarget(name); !valid || wanted[name] {
			return nil, ErrConflict
		}
		wanted[name] = true
	}
	found := make(map[string]UnitObservation, len(names))
	budget := 0
	for _, row := range listed {
		if !wanted[row.Name] {
			continue
		}
		if _, duplicate := found[row.Name]; duplicate || !row.Path.IsValid() {
			return nil, ErrConflict
		}
		u := UnitObservation{Name: row.Name, LoadState: row.LoadState, ActiveState: row.ActiveState, SubState: row.SubState, JobID: row.JobID}
		if u.LoadState == "loaded" {
			_, kind, _ := unitTarget(row.Name)
			if kind == ".mount" {
				kind = "Mount"
			} else {
				kind = "Automount"
			}
			var where dbus.Variant
			if err := m.conn.Object(m.owner, row.Path).CallWithContext(ctx, propertiesInterface+".Get", 0, "org.freedesktop.systemd1."+kind, "Where").Store(&where); err != nil {
				return nil, &operationError{"read loaded unit mount location", err}
			}
			var ok bool
			u.Where, ok = where.Value().(string)
			if !ok {
				return nil, ErrConflict
			}
		}
		budget += len(u.Name) + len(u.LoadState) + len(u.ActiveState) + len(u.SubState) + len(u.Where) + 128
		if budget > MaxSnapshotBytes {
			return nil, ErrLimit
		}
		found[u.Name] = u
	}
	result := make([]UnitObservation, 0, len(names))
	for _, name := range names {
		u, exists := found[name]
		if !exists {
			u = UnitObservation{Name: name, LoadState: "not-found", ActiveState: "inactive"}
		}
		result = append(result, u)
	}
	if err := m.checkOwner(ctx); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return result, &operationError{"finish observing systemd plan units", err}
	}
	return result, nil
}

func (m *planManager) Reload(context.Context) error                 { return ErrUnsupported }
func (m *planManager) StartAutomount(context.Context, string) error { return ErrUnsupported }
func (m *planManager) StopAutomount(context.Context, string) error  { return ErrUnsupported }
func (m *planManager) Close() error {
	if err := m.conn.Close(); err != nil {
		return &operationError{"close systemd plan connection", err}
	}
	return nil
}
