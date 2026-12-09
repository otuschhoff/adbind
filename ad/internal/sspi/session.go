// Package sspi owns native Kerberos-only SSPI primitives and application contexts.
package sspi

import (
	"context"
	"errors"
	"time"
)

const maxToken = 1 << 20

// ErrUnavailable reports that native SSPI is not available on this platform.
var ErrUnavailable = errors.New("SSPI requires Windows")

// Attributes holds the identity, protection, and lifetime reported by SSPI.
type Attributes struct {
	Package, Client, Server                                      string
	Mutual, Replay, Sequence, Integrity, Confidential, Delegated bool
	Trailer, Block                                               int
	KeyBits                                                      uint32
	Expires                                                      time.Time
	Starts                                                       time.Time
	EncryptionAlgorithm                                          uint32
	EncryptionName                                               string
}

// Metadata is retained from existing proof queries only, with no ticket/key
// retrieval. Context lifetime and ALG_ID must not be called ticket metadata.
type Metadata struct {
	Established            bool
	Server, EncryptionName string
	Starts, Expires        time.Time
	Algorithm, KeyBits     uint32
}

type session interface {
	contextSession
	credentialSession
	Close() error
}

type contextSession interface {
	Initialize(context.Context, string, []byte, []byte, bool) ([]byte, bool, error)
	Attributes(context.Context) (Attributes, error)
	Wrap([]byte, bool, uint32) ([]byte, error)
	Unwrap([]byte, uint32) ([]byte, bool, error)
	Expiry() (time.Time, error)
}

type credentialSession interface {
	Principal() (string, error)
}

// ValidateCFXToken checks the bounds, header, and sender direction of an RFC 4121 wrap token.
func ValidateCFXToken(token []byte, acceptor bool) error {
	if len(token) < 16 || len(token) > maxToken || token[0] != 5 || token[1] != 4 ||
		token[2]&^cfxFlagsMask != 0 || token[3] != 255 || (token[2]&1 != 0) != acceptor {
		return errors.New("SSPI requires bounded RFC 4121 CFX records with the correct peer direction; legacy DES/RC4 tokens are unsupported")
	}

	return nil
}
