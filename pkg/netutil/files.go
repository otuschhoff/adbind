package netutil

import (
	"errors"
	"io"
	"os"
)

func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	return readInput(path, maxBytes, false)
}

func ReadPrivateFile(path string, maxBytes int64) ([]byte, error) {
	return readInput(path, maxBytes, true)
}

func ReadRootPrivateFile(path string, maxBytes int64) ([]byte, error) {
	return readOwnedFile(path, maxBytes, openRootPrivateInput)
}

func ReadControlledFile(path string, maxBytes int64) (body []byte, err error) {
	return readOwnedFile(path, maxBytes, openControlledInput)
}

func ReadTrustedFile(path string, maxBytes int64) ([]byte, error) {
	return readOwnedFile(path, maxBytes, openTrustedInput)
}

func ReadRootControlledFile(path string, maxBytes int64) ([]byte, error) {
	return readOwnedFile(path, maxBytes, openRootControlledInput)
}

func readOwnedFile(path string, maxBytes int64, open func(string) (*os.File, error)) (body []byte, err error) {
	if maxBytes < 1 {
		return nil, errors.New("invalid file size limit")
	}
	file, err := open(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
	body, err = io.ReadAll(io.LimitReader(file, maxBytes+1))
	if len(body) > int(maxBytes) || err != nil {
		clear(body)
		return nil, errors.Join(errors.New("controlled input exceeds size limit or could not be read"), err)
	}
	return body, nil
}

func readInput(path string, maxBytes int64, private bool) (body []byte, err error) {
	if maxBytes < 1 {
		return nil, errors.New("invalid file size limit")
	}
	open := openRegularInput
	if private {
		open = OpenPrivateInput
	}
	file, err := open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		err = errors.Join(err, file.Close())
		if private && err != nil {
			clear(body)
			body = nil
		}
	}()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.New("input must be a bounded regular file")
	}
	body, err = io.ReadAll(io.LimitReader(file, maxBytes+1))
	if len(body) > int(maxBytes) {
		for index := range body {
			body[index] = 0
		}
		return nil, errors.New("input exceeds file size limit")
	}
	if private && err != nil {
		clear(body)
		return nil, err
	}
	return body, err
}
