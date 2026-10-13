//go:build !linux

package automount

import "context"

func (c *CollisionChecker) Check(context.Context, *Generation, Ownership) error {
	return ErrUnsupported
}

func ReadSystemd(context.Context) (*SystemdView, error) {
	return nil, ErrUnsupported
}
