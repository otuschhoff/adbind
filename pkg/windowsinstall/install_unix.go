//go:build !windows

package windowsinstall

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func Enable(context.Context, Options) (Result, error) {
	return Result{}, windowsplatform.ErrUnsupported
}
