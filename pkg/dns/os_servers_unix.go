//go:build !windows

package dns

import (
	"errors"
	"io"
	"os"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func loadOSDNSServers(appLogger *logging.Logger) []string {
	return loadResolverConfig(func() (io.ReadCloser, error) { return os.Open("/etc/resolv.conf") }, func(err error) {
		stage := "read"
		if failure, ok := errors.AsType[*resolverConfigError](err); ok {
			stage = failure.stage
		}
		appLogger.Warnf("[DNS-SERVERS] OS resolver configuration unavailable (stage=%s); using topology/configured fallback where available", stage)
	})
}
