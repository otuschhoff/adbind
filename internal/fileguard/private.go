// Package fileguard provides the daemon's bounded, read-only private input policy.
package fileguard

import (
	"errors"
	"io"
	"math"
	"os"
)

// OpenPrivateInput validates the opened handle without creating or changing files.
func OpenPrivateInput(path string) (*os.File, error) {
	return openPrivateInput(path)
}

// ReadPrivateFile rejects non-private or redirected inputs and erases partial
// results on every failure, including close failures.
//
//nolint:nonamedreturns // Deferred cleanup must clear and withhold the returned bytes on any error.
func ReadPrivateFile(path string, maxBytes int64) (body []byte, err error) {
	if maxBytes < 1 || maxBytes == math.MaxInt64 {
		return nil, errors.New("invalid file size limit")
	}
	file, err := openPrivateInput(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, file.Close())
		if err != nil {
			clear(body)
			body = nil
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("input must be a bounded regular file")
	}
	body, err = io.ReadAll(io.LimitReader(file, maxBytes+1))
	if int64(len(body)) > maxBytes {
		return body, errors.New("input exceeds file size limit")
	}
	return body, err //nolint:wrapcheck // Preserve the original read error in the joined cleanup result.
}
