//go:build !linux

package kerberos

import (
	"context"

	"github.com/otuschhoff/adbind/ad/internal/fileguard"
	"github.com/otuschhoff/gokrb5/v8/credentials"
)

const fileCCacheSupported = false

func resolveFileCCache(string) (string, error) { return "", ErrCCacheUnsupported }

func writeLeaseCCache(context.Context, string, cacheWrite, func(func() error) error) (CCacheWriteResult, error) {
	return 0, ErrCCacheUnsupported
}

func readFileCCache(_ context.Context, path string) ([]byte, error) {
	return fileguard.ReadPrivateFile(path, 1<<20)
}

func appendFileTicket(context.Context, string, *credentials.CCache, func(func() error) error) error {
	return ErrCCacheUnsupported
}
