//go:build !linux

package kerberos

import "context"

const fileCCacheSupported = false

func resolveFileCCache(string) (string, error) { return "", ErrCCacheUnsupported }

func stageFileCCache(context.Context, string, []byte, func(func() error) error) error {
	return ErrCCacheUnsupported
}
