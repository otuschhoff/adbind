package fileguard

import (
	"errors"
	"io"
	"math"
)

// ReadRegularFile reads a bounded regular input. Unlike private credential
// input, trust bundles may be public and (on Unix) reached through symlinks.
func ReadRegularFile(path string, maxBytes int64) (body []byte, err error) {
	if maxBytes < 1 || maxBytes == math.MaxInt64 {
		return nil, errors.New("invalid file size limit")
	}
	file, err := openRegularInput(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.Join(errors.New("input must be a bounded regular file"), err)
	}
	body, err = io.ReadAll(io.LimitReader(file, maxBytes+1))
	if int64(len(body)) > maxBytes {
		clear(body)
		return nil, errors.New("input exceeds file size limit")
	}
	return body, err
}
