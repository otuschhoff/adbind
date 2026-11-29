//go:build !linux

package automount

import "context"

// Reconciler is an inert compatibility type outside Linux.
type Reconciler struct{}

// SystemdLifecycleManager is unavailable outside Linux.
type SystemdLifecycleManager struct{}

// OpenLifecycleManager returns ErrUnsupported outside Linux.
func OpenLifecycleManager(context.Context) (*SystemdLifecycleManager, error) {
	return nil, ErrUnsupported
}

// Inspect returns ErrUnsupported outside Linux.
func (*SystemdLifecycleManager) Inspect(context.Context) (*SystemdView, error) {
	return nil, ErrUnsupported
}

// Observe returns ErrUnsupported outside Linux.
func (*SystemdLifecycleManager) Observe(context.Context, []string, bool) ([]UnitObservation, error) {
	return nil, ErrUnsupported
}

// Reload returns ErrUnsupported outside Linux.
func (*SystemdLifecycleManager) Reload(context.Context) error { return ErrUnsupported }

// StartAutomount returns ErrUnsupported outside Linux.
func (*SystemdLifecycleManager) StartAutomount(context.Context, string) error { return ErrUnsupported }

// StopAutomount returns ErrUnsupported outside Linux.
func (*SystemdLifecycleManager) StopAutomount(context.Context, string) error { return ErrUnsupported }

// Close has no resources to release outside Linux.
func (*SystemdLifecycleManager) Close() error { return nil }

// OpenReconciler returns ErrUnsupported without opening host resources.
func OpenReconciler(context.Context, LifecycleDependencies) (*Reconciler, error) {
	return nil, ErrUnsupported
}

// Reconcile returns ErrUnsupported without inspecting or changing host state.
func (r *Reconciler) Reconcile(context.Context, *Generation, *Snapshot, bool) (ReconcileResult, error) {
	return ReconcileResult{}, ErrUnsupported
}

// Recover returns ErrUnsupported without inspecting publication state.
func (r *Reconciler) Recover(context.Context) (ReconcileResult, error) {
	return ReconcileResult{}, ErrUnsupported
}

// Close succeeds without releasing any resources on this platform.
func (r *Reconciler) Close() error { return nil }

// SetReader does nothing because reconciliation is not supported on this platform.
func (r *Reconciler) SetReader(*Reader) {}
