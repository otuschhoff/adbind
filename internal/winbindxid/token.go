// Package winbindxid defines the token grammar for Winbind Unix IDs.
package winbindxid

import "strconv"

func kind(b byte) byte {
	switch b {
	case 'U', 'u':
		return 'U'
	case 'G', 'g':
		return 'G'
	case 'B', 'b':
		return 'B'
	default:
		return 0
	}
}

// IsPrefix reports whether b can begin an XID token.
func IsPrefix(b byte) bool { return kind(b) != 0 }

// ParseToken parses an ASCII kind and an unsigned decimal uint32.
// Callers own whitespace handling and invalid-list policy.
func ParseToken(token string) (byte, uint32, bool) {
	if len(token) < 2 {
		return 0, 0, false
	}
	k := kind(token[0])
	if k == 0 {
		return 0, 0, false
	}
	for i := 1; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return 0, 0, false
		}
	}
	id, err := strconv.ParseUint(token[1:], 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return k, uint32(id), true
}
