package hostconfig

import (
	"context"
	"errors"
)

// ErrUnsupported reports that host-file integration is unavailable on Windows.
var ErrUnsupported = errors.New("host-file integration for Linux is unsupported on Windows")

func hostPlatformError() error { return ErrUnsupported }

// ValidateIncludes validates the policy on Windows before host integration reports its platform limitation.
func ValidateIncludes(policy Policy) error { return policy.Validate() }

// ValidateAndReloadSSH always returns ErrUnsupported on Windows.
func ValidateAndReloadSSH(context.Context) error { return ErrUnsupported }
