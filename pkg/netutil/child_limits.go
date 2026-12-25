// Package netutil provides network lifecycle, work admission, and bounded file input helpers.
package netutil

import "errors"

// ChildLimits inherits omitted limits without multiplying the parent's budget.
// Explicit caps cannot exceed the aggregate owner's caps.
func ChildLimits(parent, child Limits) (Limits, error) {
	if parent.MaxConnections < 0 || parent.MaxWorkers < 0 || parent.MaxBytes < 0 ||
		parent.IOTimeout < 0 || parent.RequestTimeout < 0 || parent.ShutdownTimeout < 0 {
		return Limits{}, errors.New("aggregate limits must be non-negative")
	}
	parent = parent.WithDefaults()
	for _, pair := range [...]struct{ value, cap int64 }{
		{int64(child.MaxConnections), int64(parent.MaxConnections)},
		{int64(child.MaxWorkers), int64(parent.MaxWorkers)},
		{child.MaxBytes, parent.MaxBytes},
		{int64(child.IOTimeout), int64(parent.IOTimeout)},
		{int64(child.RequestTimeout), int64(parent.RequestTimeout)},
		{int64(child.ShutdownTimeout), int64(parent.ShutdownTimeout)},
	} {
		if pair.value < 0 || pair.value > pair.cap {
			return Limits{}, errors.New("endpoint limits must be non-negative and no greater than aggregate limits")
		}
	}
	if child.MaxConnections == 0 {
		child.MaxConnections = parent.MaxConnections
	}
	if child.MaxWorkers == 0 {
		child.MaxWorkers = parent.MaxWorkers
	}
	if child.MaxBytes == 0 {
		child.MaxBytes = parent.MaxBytes
	}
	if child.IOTimeout == 0 {
		child.IOTimeout = parent.IOTimeout
	}
	if child.RequestTimeout == 0 {
		child.RequestTimeout = parent.RequestTimeout
	}
	if child.ShutdownTimeout == 0 {
		child.ShutdownTimeout = parent.ShutdownTimeout
	}
	return child, nil
}
