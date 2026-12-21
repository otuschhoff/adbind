// Package credentialbackend defines non-secret machine credential ownership.
package credentialbackend

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
)

// Kind identifies the configured machine credential backend.
type Kind string

const (
	// Keytab uses a Kerberos keytab and is the default backend.
	Keytab Kind = "keytab"
	// SSPI selects native Windows machine credentials but is not yet available.
	SSPI Kind = "sspi"
)

// ErrUnavailable indicates that the selected SSPI backend is not yet enabled.
var ErrUnavailable = errors.New("SSPI machine credentials are unavailable pending W19 native qualification")

// Parse validates a backend name, defaulting to Keytab when the value is empty.
// A valid name does not imply that the backend is available.
func Parse(value string) (Kind, error) {
	switch Kind(value) {
	case "", Keytab:
		return Keytab, nil
	case SSPI:
		return SSPI, nil
	default:
		return "", errors.New("kerberos.credential_backend must be keytab or sspi")
	}
}

// RequireAvailable rejects invalid backend names and returns ErrUnavailable for SSPI.
func RequireAvailable(kind Kind) error {
	parsed, err := Parse(string(kind))
	if err != nil {
		return err
	}
	if parsed == SSPI {
		return ErrUnavailable
	}
	return nil
}

// Identity scopes credentials and authorization without retaining secret bytes.
type Identity struct {
	Backend    Kind   `json:"backend"`
	Principal  string `json:"principal"`
	ObjectSID  string `json:"object_sid,omitempty"`
	ObjectGUID string `json:"object_guid,omitempty"`
}

// Scope returns a deterministic identifier derived from the non-secret identity fields.
func (i Identity) Scope() string {
	var scratch [256]byte
	body := appendScopeField(scratch[:0], string(i.Backend))
	body = appendScopeField(body, i.Principal)
	if i.ObjectSID != "" || i.ObjectGUID != "" {
		body = appendScopeField(body, i.ObjectSID)
		body = appendScopeField(body, i.ObjectGUID)
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func appendScopeField(dst []byte, value string) []byte {
	dst = strconv.AppendInt(dst, int64(len(value)), 10)
	dst = append(dst, ':')
	return append(dst, value...)
}
