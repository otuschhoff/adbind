//go:build !linux

package automount

import "context"

type Reconciler struct{}

func OpenLifecycleManager(context.Context) (LifecycleManager, error) { return nil, ErrUnsupported }
func OpenReconciler(context.Context, LifecycleDependencies) (*Reconciler, error) {
	return nil, ErrUnsupported
}

func (r *Reconciler) Reconcile(context.Context, *Generation, *Snapshot, bool) (ReconcileResult, error) {
	return ReconcileResult{}, ErrUnsupported
}

func (r *Reconciler) Recover(context.Context) (ReconcileResult, error) {
	return ReconcileResult{}, ErrUnsupported
}
func (r *Reconciler) Close() error      { return nil }
func (r *Reconciler) SetReader(*Reader) {}
