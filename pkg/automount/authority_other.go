//go:build !linux

package automount

import "context"

// CheckRuntimeAuthority returns ErrUnsupported outside Linux.
func CheckRuntimeAuthority(context.Context) error { return ErrUnsupported }
