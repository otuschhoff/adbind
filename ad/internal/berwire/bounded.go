// Package berwire bounds BER snapshots before dependency decoding.
package berwire

import (
	"errors"
	"io"
)

const SnapshotLimit = 1 << 20

// Validate bounds a complete BER snapshot, including concatenated messages.
func Validate(frame []byte) error {
	if len(frame) == 0 || len(frame) > SnapshotLimit {
		return errors.New("BER snapshot must be nonempty and at most 1 MiB")
	}
	return Bounded(frame)
}

// Bounded validates a BER body, permitting an empty body.
func Bounded(body []byte) error {
	return BoundedWithLimit(body, 8192)
}

func BoundedWithLimit(body []byte, maxNodes int) error {
	stack := [][]byte{body}
	nodes := 0
	for len(stack) != 0 {
		index := len(stack) - 1
		input := stack[index]
		if len(input) == 0 {
			stack = stack[:index]
			continue
		}
		if len(input) < 2 || input[0]&31 == 31 {
			return errors.New("invalid bounded upstream BER tag")
		}
		nodes++
		if nodes > maxNodes {
			return errors.New("upstream LDAP BER node limit exceeded")
		}
		header, length := 2, uint64(input[1])
		if input[1]&128 != 0 {
			width := int(input[1] & 127)
			if width == 0 || width > 4 || len(input) < 2+width {
				return errors.New("invalid bounded upstream BER length")
			}
			header, length = 2+width, 0
			for _, octet := range input[2:header] {
				length = length<<8 | uint64(octet)
			}
		}
		if length > uint64(len(input)-header) {
			return io.ErrUnexpectedEOF
		}
		end := header + int(length)
		stack[index] = input[end:]
		if input[0]&32 != 0 {
			if len(stack) >= 8 {
				return errors.New("upstream LDAP BER nesting exceeds eight")
			}
			stack = append(stack, input[header:end])
		}
	}
	return nil
}
