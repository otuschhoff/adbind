package syntax

import (
	"errors"

	"github.com/otuschhoff/adbind/ad/secdesc"
)

// DecodeGUID validates a 16-byte raw binary Windows mixed-endian objectGUID
// and returns it as a [secdesc.GUID].
func DecodeGUID(raw []byte) (secdesc.GUID, error) {
	g, err := secdesc.DecodeGUID(raw)
	if err != nil {
		return secdesc.GUID{}, errors.Join(ErrMalformed, err)
	}
	return g, nil
}

// EncodeGUID returns a caller-owned 16-byte copy of g in Windows mixed-endian
// binary wire order.
func EncodeGUID(g secdesc.GUID) []byte {
	return g.Bytes()
}

// FormatGUID decodes a 16-byte raw binary objectGUID into canonical lowercase
// hyphenated UUID string form.
func FormatGUID(raw []byte) (string, error) {
	g, err := DecodeGUID(raw)
	if err != nil {
		return "", err
	}
	return g.String(), nil
}
