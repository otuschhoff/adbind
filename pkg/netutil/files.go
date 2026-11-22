package netutil

import (
	"errors"
	"io"
	"os"

	"github.com/otuschhoff/adbind/ad/compat/keytab"
)

// ReadRegularFile reads at most maxBytes from a regular file without checking
// ownership or privacy. It rejects oversized files and can return bytes with
// a read or close error.
func ReadRegularFile(path string, maxBytes int64) ([]byte, error) {
	return readInput(path, maxBytes)
}

// ReadPrivateFile reads at most maxBytes under the platform policy used by
// [OpenPrivateInput]. It discards the bytes on any error, including a close error.
func ReadPrivateFile(path string, maxBytes int64) ([]byte, error) {
	return keytab.ReadPrivateFile(path, maxBytes)
}

// ReadRootPrivateFile reads at most maxBytes from a private, single-link
// regular file under root-controlled directories. It requires an effective
// UID of root, not root ownership of the file, and is unsupported on Windows.
func ReadRootPrivateFile(path string, maxBytes int64) ([]byte, error) {
	return readOwnedFile(path, maxBytes, openRootPrivateInput)
}

// ReadControlledFile reads at most maxBytes. On Unix, it requires trusted
// parent directories and a single-link regular file owned by root or the
// effective user, with permissions no broader than 0640. On Windows it uses
// the private input policy.
func ReadControlledFile(path string, maxBytes int64) (body []byte, err error) {
	return readOwnedFile(path, maxBytes, openControlledInput)
}

// ReadTrustedFile reads at most maxBytes. On Unix, it uses the same ownership
// and ancestry checks as [ReadControlledFile] but allows permission bits in
// 0644 instead of 0640. On Windows, it uses the regular input policy.
func ReadTrustedFile(path string, maxBytes int64) ([]byte, error) {
	return readOwnedFile(path, maxBytes, openTrustedInput)
}

// ReadRootControlledFile reads at most maxBytes under the Unix trusted file
// policy, requiring both the file and its parent directories to be owned by
// root. It is unsupported on Windows.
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

func readInput(path string, maxBytes int64) (body []byte, err error) {
	if maxBytes < 1 {
		return nil, errors.New("invalid file size limit")
	}
	file, err := openRegularInput(path)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, file.Close()) }()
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
	return body, err
}
