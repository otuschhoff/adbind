//go:build linux

package automount

import (
	"context"
	"errors"

	"github.com/godbus/dbus/v5"
)

const planUnitBudgetOverhead = 128

// Unlike the lifecycle adapter, planning never subscribes to manager events
// or sets up job listeners. Only loaded-unit enumeration/property reads occur.
type planManager struct {
	conn  *dbus.Conn
	owner string
}

func openPlanManager(ctx context.Context) (*planManager, error) {
	return openPlanManagerSocket(ctx, systemBusSocketPath)
}

func openPlanManagerSocket(ctx context.Context, socket string) (*planManager, error) {
	if ctx == nil {
		return nil, errors.New("systemd plan manager requires context")
	}
	conn, err := connectInspectionBus(ctx, socket)
	if err != nil {
		return nil, err
	}
	m := &planManager{conn: conn}
	if err := conn.BusObject().CallWithContext(ctx, dbusGetNameOwnerMethod, 0, systemdBusName).Store(&m.owner); err != nil {
		return nil, &operationError{"resolve systemd manager bus owner", errors.Join(err, conn.Close())}
	}
	return m, nil
}

func (m *planManager) checkOwner(ctx context.Context) error {
	if m == nil || m.conn == nil {
		return errors.New("systemd plan manager is not connected")
	}
	var owner string
	if err := m.conn.BusObject().CallWithContext(ctx, dbusGetNameOwnerMethod, 0, systemdBusName).Store(&owner); err != nil {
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
	found, err := m.observeListed(ctx, wanted, listed)
	if err != nil {
		return nil, err
	}
	result := make([]UnitObservation, 0, len(names))
	for _, name := range names {
		u, exists := found[name]
		if !exists {
			u = UnitObservation{Name: name, LoadState: unitLoadNotFound, ActiveState: unitStateInact}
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

func (m *planManager) observeListed(ctx context.Context, wanted map[string]bool, listed []systemdListedUnit) (map[string]UnitObservation, error) {
	found := make(map[string]UnitObservation, len(wanted))
	budget := 0
	for _, row := range listed {
		if !wanted[row.Name] {
			continue
		}
		if _, duplicate := found[row.Name]; duplicate || !row.Path.IsValid() {
			return nil, ErrConflict
		}
		u, err := m.observeListedUnit(ctx, row)
		if err != nil {
			return nil, err
		}
		budget += len(u.Name) + len(u.LoadState) + len(u.ActiveState) + len(u.SubState) + len(u.Where) + planUnitBudgetOverhead
		if budget > MaxSnapshotBytes {
			return nil, ErrLimit
		}
		found[u.Name] = u
	}
	return found, nil
}

func (m *planManager) observeListedUnit(ctx context.Context, row systemdListedUnit) (UnitObservation, error) {
	u := UnitObservation{Name: row.Name, LoadState: row.LoadState, ActiveState: row.ActiveState, SubState: row.SubState, JobID: row.JobID}
	if u.LoadState != unitLoadLoaded {
		return u, nil
	}
	_, suffix, _ := unitTarget(row.Name)
	var where dbus.Variant
	obj := m.conn.Object(m.owner, row.Path)
	if err := obj.CallWithContext(ctx, propertiesInterface+".Get", 0, mountUnitInterface(suffix), "Where").Store(&where); err != nil {
		return UnitObservation{}, &operationError{"read loaded unit mount location", err}
	}
	target, ok := where.Value().(string)
	if !ok {
		return UnitObservation{}, ErrConflict
	}
	u.Where = target
	return u, nil
}

func (m *planManager) Reload(context.Context) error                 { return ErrUnsupported }
func (m *planManager) StartAutomount(context.Context, string) error { return ErrUnsupported }
func (m *planManager) StopAutomount(context.Context, string) error  { return ErrUnsupported }
func (m *planManager) Close() error {
	if m == nil || m.conn == nil {
		return nil
	}
	if err := m.conn.Close(); err != nil {
		return &operationError{"close systemd plan connection", err}
	}
	return nil
}
