//go:build linux

package automount

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	systemdbus "github.com/coreos/go-systemd/v22/dbus"
	"github.com/godbus/dbus/v5"
)

const (
	systemBusSocketPath      = "/run/dbus/system_bus_socket"
	dbusGetNameOwnerMethod   = "org.freedesktop.DBus.GetNameOwner"
	maxLifecycleOwnerLen     = 255
	lifecycleJobPollInterval = 25 * time.Millisecond
)

// SystemdLifecycleManager owns the bus connections for automount lifecycle jobs.
type SystemdLifecycleManager struct {
	conn   *systemdbus.Conn
	buses  []*dbus.Conn
	cancel context.CancelFunc
	owner  string
}

// OpenLifecycleManager connects to the host system bus and subscribes to
// systemd job completion signals before returning. The caller must close it.
func OpenLifecycleManager(ctx context.Context) (*SystemdLifecycleManager, error) {
	return openLifecycleBus(ctx, systemBusSocketPath)
}

func openLifecycleBus(ctx context.Context, socket string) (_ *SystemdLifecycleManager, err error) {
	if ctx == nil {
		return nil, errors.New("systemd lifecycle bus requires context")
	}
	ctx, cancel := context.WithTimeout(ctx, LifecycleTimeout)
	m := &SystemdLifecycleManager{cancel: cancel}
	defer func() {
		if err != nil {
			err = errors.Join(err, m.Close())
		}
	}()
	m.conn, err = systemdbus.NewConnection(func() (*dbus.Conn, error) {
		bus, connectInspectionBusErr := connectInspectionBus(ctx, socket)
		if connectInspectionBusErr == nil {
			m.buses = append(m.buses, bus)
		}
		return bus, connectInspectionBusErr
	})
	if err != nil {
		return nil, &operationError{"connect lifecycle system bus", err}
	}
	if len(m.buses) < 2 {
		return nil, errors.New("systemd lifecycle manager did not establish control and signal buses")
	}
	// go-systemd installs the completion listener before returning. Check its
	// match explicitly and subscribe on that same signal connection before jobs.
	signals := m.buses[1]
	if err := m.buses[0].BusObject().CallWithContext(ctx, dbusGetNameOwnerMethod, 0, systemdBusName).Store(&m.owner); err != nil {
		return nil, &operationError{"identify systemd manager owner", err}
	}
	if !validLifecycleOwner(m.owner) {
		return nil, ErrConflict
	}
	if err := signals.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.AddMatch", 0,
		"type='signal',sender='"+m.owner+"',interface='org.freedesktop.systemd1.Manager',member='JobRemoved'").Err; err != nil {
		return nil, &operationError{"match lifecycle job completion", err}
	}
	if err := signals.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.RemoveMatch", 0,
		"type='signal', interface='org.freedesktop.systemd1.Manager', member='JobRemoved'").Err; err != nil {
		return nil, &operationError{"restrict lifecycle job sender", err}
	}
	if err := signals.Object(systemdBusName, systemdManagerPath).CallWithContext(ctx, systemdManagerInterface+".Subscribe", 0).Err; err != nil {
		return nil, &operationError{"subscribe lifecycle job completion", err}
	}
	return m, nil
}

func validLifecycleOwner(owner string) bool {
	if len(owner) > maxLifecycleOwnerLen || !strings.HasPrefix(owner, ":") || !strings.Contains(owner, ".") {
		return false
	}
	for _, b := range owner[1:] {
		letter := b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
		digit := b >= '0' && b <= '9'
		if !letter && !digit && b != '.' && b != '_' && b != '-' {
			return false
		}
	}
	return true
}

// Close releases the bus connections and cancels the manager's context.
func (m *SystemdLifecycleManager) Close() error {
	if m == nil {
		return nil
	}
	var err error
	for _, bus := range m.buses {
		if bus != nil {
			err = errors.Join(err, bus.Close())
		}
	}
	if m.cancel != nil {
		m.cancel()
	}
	return err
}

// Inspect reads the current state from the subscribed systemd owner.
func (m *SystemdLifecycleManager) Inspect(ctx context.Context) (*SystemdView, error) {
	if m == nil || ctx == nil {
		return nil, errors.New("systemd lifecycle inspection requires manager and context")
	}
	if err := m.checkOwner(ctx); err != nil {
		return nil, err
	}
	view, err := readSystemdFromBus(ctx, m.buses[0])
	if err != nil {
		return nil, err
	}
	if err := m.checkOwner(ctx); err != nil {
		return nil, err
	}
	return view, nil
}

func (m *SystemdLifecycleManager) checkOwner(ctx context.Context) error {
	if m == nil || len(m.buses) == 0 || m.buses[0] == nil {
		return errors.New("systemd lifecycle manager is not connected")
	}
	var owner string
	if err := m.buses[0].BusObject().CallWithContext(ctx, dbusGetNameOwnerMethod, 0, systemdBusName).Store(&owner); err != nil {
		return &operationError{"check systemd manager owner", err}
	}
	if owner != m.owner {
		return errors.New("systemd manager owner changed")
	}
	return nil
}

// Reload reloads systemd's unit definitions.
func (m *SystemdLifecycleManager) Reload(ctx context.Context) error {
	if m == nil || ctx == nil {
		return errors.New("systemd lifecycle reload requires manager and context")
	}
	ctx, cancel := context.WithTimeout(ctx, LifecycleTimeout)
	defer cancel()
	if err := m.checkOwner(ctx); err != nil {
		return err
	}
	if err := m.conn.ReloadContext(ctx); err != nil {
		return &operationError{"reload systemd manager", err}
	}
	return errors.Join(ctx.Err(), m.checkOwner(ctx))
}

func (m *SystemdLifecycleManager) job(ctx context.Context, name string, start bool) error {
	if m == nil || ctx == nil {
		return errors.New("systemd lifecycle job requires manager and context")
	}
	_, kind, valid := unitTarget(name)
	if !valid || kind != unitSuffixAutomount {
		return ErrPolicy
	}
	ctx, cancel := context.WithTimeout(ctx, LifecycleTimeout)
	defer cancel()
	if err := m.checkOwner(ctx); err != nil {
		return err
	}
	done := make(chan string, 1)
	var err error
	if start {
		_, err = m.conn.StartUnitContext(ctx, name, "fail", done)
	} else {
		_, err = m.conn.StopUnitContext(ctx, name, "fail", done)
	}
	if err != nil {
		return &operationError{"submit systemd automount job", errors.Join(ctx.Err(), err)}
	}
	return m.waitForJob(ctx, done)
}

func (m *SystemdLifecycleManager) waitForJob(ctx context.Context, done <-chan string) error {
	ticker := time.NewTicker(lifecycleJobPollInterval)
	defer ticker.Stop()
	for {
		select {
		case result := <-done:
			if result != "done" {
				return ErrJobFailed
			}
			return errors.Join(ctx.Err(), m.checkOwner(ctx))
		case <-ctx.Done():
			return &operationError{"wait for systemd automount job", ctx.Err()}
		case <-ticker.C:
			if !m.conn.Connected() {
				return errors.New("systemd lifecycle bus disconnected before job completion")
			}
			if err := m.checkOwner(ctx); err != nil {
				return err
			}
		}
	}
}

// StartAutomount starts an automount unit and waits for the job result.
func (m *SystemdLifecycleManager) StartAutomount(ctx context.Context, name string) error {
	return m.job(ctx, name, true)
}

// StopAutomount stops an automount unit and waits for the job result.
func (m *SystemdLifecycleManager) StopAutomount(ctx context.Context, name string) error {
	return m.job(ctx, name, false)
}

// Observe reports the requested units' state, optionally loading absent units.
func (m *SystemdLifecycleManager) Observe(ctx context.Context, names []string, load bool) ([]UnitObservation, error) {
	if m == nil || ctx == nil {
		return nil, errors.New("systemd lifecycle observation requires manager and context")
	}
	if err := m.checkOwner(ctx); err != nil {
		return nil, err
	}
	if len(names) > 4*MaxMountPairs {
		return nil, ErrLimit
	}
	wanted := slices.Clone(names)
	slices.Sort(wanted)
	if hasRepeatedUnitName(wanted) {
		return nil, ErrPolicy
	}
	if err := m.prepareObservation(ctx, wanted, load); err != nil {
		return nil, err
	}
	present, err := m.observationInventory(ctx)
	if err != nil {
		return nil, err
	}
	result, err := m.observeWantedUnits(ctx, wanted, present, load)
	if err != nil {
		return nil, err
	}
	if err := m.checkOwner(ctx); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return result, &operationError{"finish observing systemd units", err}
	}
	return result, nil
}

func hasRepeatedUnitName(sortedNames []string) bool {
	for i := 1; i < len(sortedNames); i++ {
		if sortedNames[i-1] == sortedNames[i] {
			return true
		}
	}
	return false
}

func (m *SystemdLifecycleManager) observeWantedUnits(ctx context.Context, wanted []string, present map[string]dbus.ObjectPath, load bool) ([]UnitObservation, error) {
	result := make([]UnitObservation, 0, len(wanted))
	budget := 0
	for _, name := range wanted {
		unitPath, exists := present[name]
		if !exists {
			if load {
				return nil, ErrConflict
			}
			result = append(result, UnitObservation{Name: name, LoadState: unitLoadNotFound, ActiveState: unitStateInact})
			continue
		}
		u, err := m.observeUnit(ctx, name, unitPath)
		if err != nil {
			return nil, err
		}
		budget += observationBytes(u)
		if budget > MaxSnapshotBytes {
			return nil, ErrLimit
		}
		result = append(result, u)
	}
	return result, nil
}

func (m *SystemdLifecycleManager) prepareObservation(ctx context.Context, wanted []string, load bool) error {
	for _, name := range wanted {
		if _, _, ok := unitTarget(name); !ok {
			return ErrPolicy
		}
		if !load {
			continue
		}
		var p dbus.ObjectPath
		if err := m.buses[0].Object(systemdBusName, systemdManagerPath).CallWithContext(ctx, systemdManagerInterface+".LoadUnit", 0, name).Store(&p); err != nil {
			return &operationError{"load published unit definition", err}
		}
		if !p.IsValid() {
			return ErrConflict
		}
	}
	return nil
}

func (m *SystemdLifecycleManager) observationInventory(ctx context.Context) (map[string]dbus.ObjectPath, error) {
	list, err := m.conn.ListUnitsContext(ctx)
	if err != nil {
		return nil, &operationError{"observe systemd inventory", err}
	}
	if len(list) > MaxInspectionUnits {
		return nil, ErrLimit
	}
	present := make(map[string]dbus.ObjectPath, len(list))
	for _, u := range list {
		if _, duplicate := present[u.Name]; duplicate || !u.Path.IsValid() {
			return nil, ErrConflict
		}
		present[u.Name] = u.Path
	}
	return present, nil
}

func (m *SystemdLifecycleManager) observeUnit(ctx context.Context, name string, unitPath dbus.ObjectPath) (UnitObservation, error) {
	u := UnitObservation{Name: name}
	p, err := m.conn.GetUnitPropertiesContext(ctx, name)
	if err != nil {
		return UnitObservation{}, &operationError{"observe effective unit properties", err}
	}
	var ok bool
	u.LoadState, ok = p["LoadState"].(string)
	if !ok {
		return UnitObservation{}, ErrConflict
	}
	u.ActiveState, ok = p["ActiveState"].(string)
	if !ok {
		return UnitObservation{}, ErrConflict
	}
	u.SubState, ok = p["SubState"].(string)
	if !ok {
		return UnitObservation{}, ErrConflict
	}
	u.FragmentPath, ok = p["FragmentPath"].(string)
	if !ok {
		return UnitObservation{}, ErrConflict
	}
	u.DropInPaths, ok = p["DropInPaths"].([]string)
	if !ok || len(u.DropInPaths) > MaxInspectionEntries {
		return UnitObservation{}, ErrLimit
	}
	job, ok := p["Job"].([]any)
	if !ok || len(job) != 2 {
		return UnitObservation{}, ErrConflict
	}
	id, idOK := job[0].(uint32)
	jobPath, pathOK := job[1].(dbus.ObjectPath)
	if !idOK || !pathOK || !jobPath.IsValid() {
		return UnitObservation{}, ErrConflict
	}
	u.JobID = id
	if u.LoadState != unitLoadLoaded {
		return u, nil
	}
	if err := m.observeMountProperties(ctx, unitPath, &u); err != nil {
		return UnitObservation{}, err
	}
	return u, nil
}

func (m *SystemdLifecycleManager) observeMountProperties(ctx context.Context, unitPath dbus.ObjectPath, u *UnitObservation) error {
	kind := "Mount"
	if strings.HasSuffix(u.Name, unitSuffixAutomount) {
		kind = "Automount"
	}
	var properties map[string]dbus.Variant
	if err := m.buses[0].Object(systemdBusName, unitPath).CallWithContext(ctx, propertiesInterface+".GetAll", 0, "org.freedesktop.systemd1."+kind).Store(&properties); err != nil {
		return &operationError{"observe effective mount properties", err}
	}
	var ok bool
	u.Where, ok = properties["Where"].Value().(string)
	if !ok {
		return ErrConflict
	}
	u.DirectoryMode, ok = properties["DirectoryMode"].Value().(uint32)
	if !ok {
		return ErrConflict
	}
	if kind == "Automount" {
		u.IdleUSec, ok = properties["TimeoutIdleUSec"].Value().(uint64)
		if !ok {
			return ErrConflict
		}
		return nil
	}
	u.What, ok = properties["What"].Value().(string)
	if !ok {
		return ErrConflict
	}
	u.Type, ok = properties["Type"].Value().(string)
	if !ok {
		return ErrConflict
	}
	u.Options, ok = properties["Options"].Value().(string)
	if !ok {
		return ErrConflict
	}
	u.TimeoutUSec, ok = properties["TimeoutUSec"].Value().(uint64)
	if !ok {
		return ErrConflict
	}
	return nil
}

func observationBytes(u UnitObservation) int {
	budget := len(u.Name) + len(u.Where) + len(u.FragmentPath) + len(u.What) + len(u.Type) + len(u.Options) + len(u.LoadState) + len(u.ActiveState) + len(u.SubState) + 128
	for _, d := range u.DropInPaths {
		budget += len(d) + 16
	}
	return budget
}
