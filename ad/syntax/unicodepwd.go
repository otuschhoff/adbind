package syntax

import (
	"crypto/rand"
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
	passwordEntropyBytes = 256
	byteModulus          = 256
	// MinGeneratedPasswordLength is the minimum length accepted by [GeneratePassword].
	MinGeneratedPasswordLength = 12
	// MaxGeneratedPasswordLength is the maximum length accepted by [GeneratePassword].
	MaxGeneratedPasswordLength = 128
)

// GeneratePassword generates a cryptographically random password of length in
// [MinGeneratedPasswordLength, MaxGeneratedPasswordLength] containing at least
// one uppercase letter, lowercase letter, digit, and symbol suitable for Active
// Directory complexity policies.
//
// Callers should zero the returned byte slice with clear(pw[:cap(pw)]) after use.
func GeneratePassword(length int) ([]byte, error) {
	if length < MinGeneratedPasswordLength || length > MaxGeneratedPasswordLength {
		return nil, fmt.Errorf("%w: password length must be between %d and %d", ErrMalformed, MinGeneratedPasswordLength, MaxGeneratedPasswordLength)
	}
	const (
		upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ"
		lower   = "abcdefghijkmnopqrstuvwxyz"
		digits  = "23456789"
		symbols = "!@#$%^&*()-_=+[]{}.,:?"
		all     = upper + lower + digits + symbols
	)
	classes := [...]string{upper, lower, digits, symbols}
	var pool byteEntropyPool
	defer clear(pool.buf[:])

	pw := make([]byte, length)
	for i, set := range classes {
		idx, err := pool.intn(len(set))
		if err != nil {
			clear(pw)
			return nil, err
		}
		pw[i] = set[idx]
	}
	for i := len(classes); i < length; i++ {
		idx, err := pool.intn(len(all))
		if err != nil {
			clear(pw)
			return nil, err
		}
		pw[i] = all[idx]
	}
	for i := len(pw) - 1; i > 0; i-- {
		j, err := pool.intn(i + 1)
		if err != nil {
			clear(pw)
			return nil, err
		}
		pw[i], pw[j] = pw[j], pw[i]
	}
	return pw, nil
}

type byteEntropyPool struct {
	buf [passwordEntropyBytes]byte
	pos int
	end int
}

// intn returns an unbiased uniform random integer in [0, bound) for 0 < bound <= 256.
func (p *byteEntropyPool) intn(bound int) (int, error) {
	if bound <= 0 || bound > byteModulus {
		return 0, fmt.Errorf("%w: invalid entropy bound %d", ErrMalformed, bound)
	}
	limit := byteModulus - (byteModulus % bound)
	for {
		if p.pos >= p.end {
			if _, err := rand.Read(p.buf[:]); err != nil {
				return 0, fmt.Errorf("generate random password: %w", err)
			}
			p.pos = 0
			p.end = len(p.buf)
		}
		v := int(p.buf[p.pos])
		p.pos++
		if v < limit {
			return v % bound, nil
		}
	}
}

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
