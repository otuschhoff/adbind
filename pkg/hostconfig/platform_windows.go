package hostconfig

import (
	"context"
	"errors"
)

var ErrUnsupported = errors.New("Linux host-file integration is unsupported on Windows")

func hostPlatformError() error { return ErrUnsupported }

func ValidateIncludes(policy Policy) error { return policy.Validate() }

func ValidateAndReloadSSH(context.Context) error { return ErrUnsupported }
