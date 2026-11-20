//go:build !windows

package windowsinstall

import (
	"context"

	"github.com/otuschhoff/adbind/pkg/windowsplatform"
)

func Inspect(context.Context, ManageOptions) (ServiceView, error) {
	return ServiceView{}, windowsplatform.ErrUnsupported
}

func Disable(context.Context, ManageOptions) (ServiceView, error) {
	return ServiceView{}, windowsplatform.ErrUnsupported
}

func Restart(context.Context, ManageOptions) (ServiceView, error) {
	return ServiceView{}, windowsplatform.ErrUnsupported
}
