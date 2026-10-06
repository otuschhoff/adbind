package netutil

import (
	"errors"
	"io"
	"os"
	"syscall"
)

func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 1 {
		return nil, errors.New("invalid file size limit")
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("input must be a bounded regular file")
	}
	body, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if len(body) > int(maxBytes) {
		for index := range body {
			body[index] = 0
		}
		return nil, errors.New("input exceeds file size limit")
	}
	return body, err
}
