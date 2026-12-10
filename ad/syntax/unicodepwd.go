package syntax

import (
	"encoding/binary"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	utf16CodeUnitBytes   = 2
	unicodePwdQuoteCount = 2
	maxUnicodePwdBytes   = 2048
	bmpMaxRune           = 0xFFFF
)

// EncodeUnicodePwd validates password as non-empty UTF-8 (without NUL bytes)
// and encodes "<password>" as UTF-16LE bytes suitable for LDAPS or GSS-sealed
// Active Directory unicodePwd modify requests.
//
// Callers should zero the returned byte slice with clear() after use.
func EncodeUnicodePwd(password []byte) ([]byte, error) {
	if len(password) == 0 || len(password) > maxUnicodePwdBytes || !utf8.Valid(password) {
		return nil, fmt.Errorf("%w: unicodePwd requires bounded non-empty valid UTF-8", ErrMalformed)
	}
	units := unicodePwdQuoteCount
	for i := 0; i < len(password); {
		r, size := utf8.DecodeRune(password[i:])
		if r == 0 {
			return nil, fmt.Errorf("%w: unicodePwd must not contain NUL bytes", ErrMalformed)
		}
		if r > bmpMaxRune {
			units += 2
		} else {
			units++
		}
		i += size
	}

	out := make([]byte, units*utf16CodeUnitBytes)
	pos := 0
	binary.LittleEndian.PutUint16(out[pos:], uint16('"'))
	pos += utf16CodeUnitBytes
	for i := 0; i < len(password); {
		r, size := utf8.DecodeRune(password[i:])
		if r > bmpMaxRune {
			r1, r2 := utf16.EncodeRune(r)
			binary.LittleEndian.PutUint16(out[pos:], uint16(r1)) //nolint:gosec // utf16.EncodeRune returns a 16-bit surrogate code unit.
			pos += utf16CodeUnitBytes
			binary.LittleEndian.PutUint16(out[pos:], uint16(r2)) //nolint:gosec // utf16.EncodeRune returns a 16-bit surrogate code unit.
			pos += utf16CodeUnitBytes
		} else {
			binary.LittleEndian.PutUint16(out[pos:], uint16(r)) //nolint:gosec // r is validated <= 0xFFFF (BMP) above.
			pos += utf16CodeUnitBytes
		}
		i += size
	}
	binary.LittleEndian.PutUint16(out[pos:], uint16('"'))
	return out, nil
}
