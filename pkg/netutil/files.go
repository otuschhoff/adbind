package netutil

import (
	"errors"
	"fmt"
	"io"
	"math"
	"os"

	"github.com/otuschhoff/adbind/internal/fileguard"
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
	body, err := fileguard.ReadPrivateFile(path, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("read private input: %w", err)
	}
	return body, nil
}

// ReadRootPrivateFile reads at most maxBytes from a private, single-link
// regular file under root-controlled directories. It requires an effective
// UID of root, not root ownership of the file, and is unsupported on Windows.
// On Linux it rejects parent traversal ("..") in the input path.
func ReadRootPrivateFile(path string, maxBytes int64) ([]byte, error) {
	return readOwnedFile(path, maxBytes, openRootPrivateInput)
}

// ReadControlledFile reads at most maxBytes. On Unix, it requires trusted
// parent directories and a single-link regular file owned by root or the
// effective user, with permissions no broader than 0640. On Linux it rejects
// parent traversal ("..") in the input path. On Windows it uses the private
// input policy.
func ReadControlledFile(path string, maxBytes int64) ([]byte, error) {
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

func readOwnedFile(path string, maxBytes int64, open func(string) (*os.File, error)) ([]byte, error) {
	if maxBytes < 1 {
		return nil, errors.New("invalid file size limit")
	}
	file, err := open(path)
	if err != nil {
		return nil, err
	}
	body, readErr := io.ReadAll(io.LimitReader(file, inputReadLimit(maxBytes)))
	closeErr := file.Close()
	if int64(len(body)) > maxBytes || readErr != nil {
		clear(body)
		return nil, errors.Join(
			errors.New("controlled input exceeds size limit or could not be read"),
			readErr,
			closeErr,
		)
	}
	if closeErr != nil {
		return body, fmt.Errorf("close controlled input: %w", closeErr)
	}
	return body, nil
}

func readInput(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 1 {
		return nil, errors.New("invalid file size limit")
	}
	file, err := openRegularInput(path)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		return nil, errors.Join(fmt.Errorf("stat regular input: %w", err), file.Close())
	}
	if !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, errors.Join(errors.New("input must be a bounded regular file"), file.Close())
	}
	body, readErr := io.ReadAll(io.LimitReader(file, inputReadLimit(maxBytes)))
	closeErr := file.Close()
	if int64(len(body)) > maxBytes {
		clear(body)
		return nil, errors.Join(errors.New("input exceeds file size limit"), closeErr)
	}
	if readErr != nil {
		readErr = fmt.Errorf("read bounded regular input: %w", readErr)
	}
	if closeErr != nil {
		closeErr = fmt.Errorf("close regular input: %w", closeErr)
	}
	return body, errors.Join(readErr, closeErr)
}

func inputReadLimit(maxBytes int64) int64 {
	if maxBytes == math.MaxInt64 {
		return maxBytes
	}
	return maxBytes + 1
}
