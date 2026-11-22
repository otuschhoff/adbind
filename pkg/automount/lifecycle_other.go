//go:build !linux

package automount

import "context"

// Reconciler is an inert compatibility type outside Linux.
type Reconciler struct{}

// OpenLifecycleManager returns ErrUnsupported outside Linux.
func OpenLifecycleManager(context.Context) (LifecycleManager, error) { return nil, ErrUnsupported }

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
