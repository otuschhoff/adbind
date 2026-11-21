//go:build !windows

package sspi

import "context"

//nolint:ireturn // This platform stub matches the shared credential acquisition seam.
func acquire(context.Context) (session, error) { return nil, ErrUnavailable }
