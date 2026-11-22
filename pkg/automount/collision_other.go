//go:build !linux

package automount

import "context"

// Check returns ErrUnsupported outside Linux; it does not inspect host state.
func (c *CollisionChecker) Check(context.Context, *Generation, Ownership) error {
	return ErrUnsupported
}

// ReadSystemd returns no inventory and ErrUnsupported outside Linux.
func ReadSystemd(context.Context) (*SystemdView, error) {
	return nil, ErrUnsupported
}
