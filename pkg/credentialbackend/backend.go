// Package credentialbackend defines non-secret machine credential ownership.
package credentialbackend

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

type Kind string

const (
	Keytab Kind = "keytab"
	SSPI   Kind = "sspi"
)

var ErrUnavailable = errors.New("SSPI machine credentials are unavailable pending W19 native qualification")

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

func (i Identity) Scope() string {
	body := []byte(fmt.Sprintf("%d:%s%d:%s", len(i.Backend), i.Backend, len(i.Principal), i.Principal))
	if i.ObjectSID != "" || i.ObjectGUID != "" {
		body = append(body, []byte(fmt.Sprintf("%d:%s%d:%s", len(i.ObjectSID), i.ObjectSID, len(i.ObjectGUID), i.ObjectGUID))...)
	}
	return fmt.Sprintf("%x", sha256.Sum256(body))
}
