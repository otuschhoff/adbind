//go:build !windows

package sspi

import "context"

func acquire(context.Context) (session, error) { return nil, ErrUnavailable }
