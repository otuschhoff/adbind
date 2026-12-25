// Package berwire bounds BER snapshots before dependency decoding.
package berwire

import (
	"errors"
	"io"
)

const (
	// SnapshotLimit is the largest accepted complete snapshot in bytes.
	SnapshotLimit = 1 << 20

	defaultMaxBERNodes = 8192
	maxBERDepth        = 8
	berMinHeaderBytes  = 2
	berTagNumberMask   = 0x1f
	berConstructedBit  = 0x20
	berLengthMask      = 0x7f
	berLongLengthBit   = 0x80
	berMaxLengthWidth  = 4
	berOctetBits       = 8
)

// Validate bounds a complete BER snapshot, including concatenated messages.
func Validate(frame []byte) error {
	if len(frame) == 0 || len(frame) > SnapshotLimit {
		return errors.New("BER snapshot must be nonempty and at most 1 MiB")
	}
	return Bounded(frame)
}

// Bounded validates a BER body, permitting an empty body.
func Bounded(body []byte) error {
	return BoundedWithLimit(body, defaultMaxBERNodes)
}

// BoundedWithLimit validates a BER body with a caller-selected node budget.
func BoundedWithLimit(body []byte, maxNodes int) error {
	// Nesting is capped at maxBERDepth (8), so a fixed stack array avoids up to
	// 4 slice-growth heap allocations per LDAP response frame.
	var stackBuf [maxBERDepth][]byte
	stackBuf[0] = body
	stack := stackBuf[:1]
	nodes := 0
	for len(stack) != 0 {
		index := len(stack) - 1
		input := stack[index]
		if len(input) == 0 {
			stack = stack[:index]
			continue
		}
		if len(input) < berMinHeaderBytes || input[0]&berTagNumberMask == berTagNumberMask {
			return errors.New("invalid bounded upstream BER tag")
		}
		nodes++
		if nodes > maxNodes {
			return errors.New("upstream LDAP BER node limit exceeded")
		}
		header, end, err := elementBounds(input)
		if err != nil {
			return err
		}
		stack[index] = input[end:]
		if input[0]&berConstructedBit != 0 {
			if len(stack) >= maxBERDepth {
				return errors.New("upstream LDAP BER nesting exceeds eight")
			}
			stack = append(stack, input[header:end])
		}
	}
	return nil
}

// elementBounds requires the caller to have checked the two-byte minimum.
func elementBounds(input []byte) (int, int, error) {
	header, length := berMinHeaderBytes, int64(input[1])
	if input[1]&berLongLengthBit != 0 {
		width := int(input[1] & berLengthMask)
		if width == 0 || width > berMaxLengthWidth || len(input) < berMinHeaderBytes+width {
			return 0, 0, errors.New("invalid bounded upstream BER length")
		}
		header, length = berMinHeaderBytes+width, 0
		for _, octet := range input[berMinHeaderBytes:header] {
			length = length<<berOctetBits | int64(octet)
		}
	}
	if length > int64(len(input)-header) {
		return 0, 0, io.ErrUnexpectedEOF
	}
	return header, header + int(length), nil
}
