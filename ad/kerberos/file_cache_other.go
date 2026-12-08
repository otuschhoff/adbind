//go:build !linux

package kerberos

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/ad/internal/fileguard"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

const fileCCacheSupported = false

func resolveFileCCacheDetailed(string) (CCacheResolution, error) {
	return CCacheResolution{Source: CCacheSourceNone, Reason: "unsupported_platform"}, ErrCCacheUnsupported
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
