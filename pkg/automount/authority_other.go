//go:build !linux

package automount

import "context"

func CheckRuntimeAuthority(context.Context) error { return ErrUnsupported }
