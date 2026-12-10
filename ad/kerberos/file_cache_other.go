//go:build !linux

package kerberos

import (
	"context"
	"fmt"
	"os"
	"runtime"

	"github.com/otuschhoff/adbind/ad/internal/fileguard"
	"github.com/otuschhoff/gokrb5/v9/credentials"
)

const fileCCacheSupported = false

func resolveFileCCacheDetailed(override string) (CCacheResolution, error) {
	return resolvePortableFileCCache(override, os.Getenv("KRB5CCNAME"), runtime.GOOS, os.Geteuid())
}

func writeLeaseCCache(context.Context, string, cacheWrite, func(func() error) error) (CCacheWriteResult, error) {
	return 0, ErrCCacheUnsupported
}

func readFileCCache(_ context.Context, path string) ([]byte, error) {
	body, err := fileguard.ReadPrivateFile(path, 1<<20)
	if err != nil {
		return nil, fmt.Errorf("read kerberos file cache: %w", err)
	}
	return body, nil
}

func appendFileTicket(context.Context, string, *credentials.CCache, func(func() error) error) error {
	return ErrCCacheUnsupported
}
