//go:build !linux

package kerberos

import "context"

const fileCCacheSupported = false

func resolveFileCCache(string) (string, error) { return "", ErrCCacheUnsupported }

func writeLeaseCCache(context.Context, string, cacheWrite, func(func() error) error) (CCacheWriteResult, error) {
	return 0, ErrCCacheUnsupported
}
