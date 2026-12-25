package protocol

import (
	"errors"
	"fmt"
	"io"
)

const (
	profileUbuntu2204AMD64 = "ubuntu2204-amd64"
	profileUbuntu2404AMD64 = "ubuntu2404-amd64"
	profileDebian12AMD64   = "debian12-amd64"
	profileDebian13AMD64   = "debian13-amd64"
	profileRocky9AMD64     = "rocky9-amd64"
	profileLeap16AMD64     = "leap16-amd64"
	profileFedora44AMD64   = "fedora44-amd64"
	profileDebian12I386    = "debian12-i386"

	clientABIAMD64 = "amd64"
	clientABII386  = "i386"
)

// readFramedBytes reads len(dst) bytes from reader, preserving bare or wrapped
// io.EOF and io.ErrUnexpectedEOF sentinels for framed connection loops.
func readFramedBytes(reader io.Reader, dst []byte, op string) error {
	if _, err := io.ReadFull(reader, dst); err != nil {
		switch {
		case errors.Is(err, io.EOF):
			return io.EOF
		case errors.Is(err, io.ErrUnexpectedEOF):
			return io.ErrUnexpectedEOF
		default:
			return fmt.Errorf("%s: %w", op, err)
		}
	}
	return nil
}
