package ldapcache

import (
	"bytes"
	"encoding/binary"
	"errors"
	"slices"
	"time"
	"unicode/utf8"
)

const (
	identityAttrObjectClass = iota
	identityAttrSAMAccountName
	identityAttrUIDNumber
	identityAttrGIDNumber
	identityAttrObjectSID
	identityAttrCount
)

const (
	cborMajorShift      = 5
	cborAddInfoMask     = 0x1f
	cborMajorBytes      = 2
	cborMajorText       = 3
	cborMajorArray      = 4
	cborMajorMap        = 5
	cborMajorTag        = 6
	cborNullByte        = 0xf6
	cborTagRFC3339      = 0
	cborAddInfoDirect   = 23
	cborAddInfoUint8    = 24
	cborAddInfoUint16   = 25
	cborAddInfoUint32   = 26
	cborAddInfoUint64   = 27
	cborUint16Bytes     = 2
	cborUint32Bytes     = 4
	cborUint64Bytes     = 8
	cborStackUnknownCap = 16
)

var (
	errInvalidCBOR      = errors.New("invalid CBOR identity map")
	errDuplicateCBORKey = errors.New("duplicate CBOR map key")
)

type identityAttrExpiry struct {
	hasMask      uint8
	hasMaxExpiry bool
	maxExpiry    time.Time
	expiries     [identityAttrCount]time.Time
}

func (e *identityAttrExpiry) reset() {
	e.hasMask = 0
	e.hasMaxExpiry = false
	e.maxExpiry = time.Time{}
	e.expiries = [identityAttrCount]time.Time{}
}

type cborKeyTracker struct {
	seenKnown uint8
	overflow  map[string]struct{}
}

func (t *cborKeyTracker) record(key []byte, unknown [][]byte) (int, [][]byte, error) {
	slot := identityAttrSlot(key)
	if slot >= 0 {
		bit := uint8(1) << slot
		if t.seenKnown&bit != 0 {
			return -1, unknown, errDuplicateCBORKey
		}
		t.seenKnown |= bit
		return slot, unknown, nil
	}
	nextUnknown, nextOverflow, err := trackUniqueUnknownKey(key, unknown, t.overflow)
	t.overflow = nextOverflow
	return -1, nextUnknown, err
}

func (e *identityAttrExpiry) UnmarshalCBOR(data []byte) error {
	e.reset()
	if len(data) == 1 && data[0] == cborNullByte {
		return nil
	}
	major, count, rest, err := cborReadHead(data)
	// Every CBOR map entry requires at least 2 bytes (key head + value head).
	if err != nil || major != cborMajorMap || count > uint64(len(rest))/2 {
		return errInvalidCBOR
	}
	var tracker cborKeyTracker
	var unknownBuf [cborStackUnknownCap][]byte
	unknown := unknownBuf[:0]

	for range count {
		key, afterKey, keyErr := cborReadStringBytes(rest)
		if keyErr != nil {
			return keyErr
		}
		slot, nextUnknown, dupErr := tracker.record(key, unknown)
		if dupErr != nil {
			return dupErr
		}
		unknown = nextUnknown
		expiry, next, timeErr := cborReadTime(afterKey)
		if timeErr != nil {
			return timeErr
		}
		e.recordExpiry(slot, expiry)
		rest = next
	}
	if len(rest) != 0 {
		return errInvalidCBOR
	}
	return nil
}

func (e *identityAttrExpiry) recordExpiry(slot int, expiry time.Time) {
	if !e.hasMaxExpiry || expiry.After(e.maxExpiry) {
		e.maxExpiry = expiry
		e.hasMaxExpiry = true
	}
	if slot >= 0 {
		e.expiries[slot] = expiry
		e.hasMask |= uint8(1) << slot
	}
}

type identityAttrValues struct {
	presentMask uint8
	values      [identityAttrCount][]string
}

func (a *identityAttrValues) reset() {
	a.presentMask = 0
	for i := range a.values {
		clear(a.values[i])
		a.values[i] = a.values[i][:0]
	}
}

func (a *identityAttrValues) UnmarshalCBOR(data []byte) error {
	a.reset()
	if len(data) == 1 && data[0] == cborNullByte {
		return nil
	}
	major, count, rest, err := cborReadHead(data)
	// Every CBOR map entry requires at least 2 bytes (key head + value head).
	if err != nil || major != cborMajorMap || count > uint64(len(rest))/2 {
		return errInvalidCBOR
	}
	var tracker cborKeyTracker
	var unknownBuf [cborStackUnknownCap][]byte
	unknown := unknownBuf[:0]

	for range count {
		key, afterKey, keyErr := cborReadStringBytes(rest)
		if keyErr != nil {
			return keyErr
		}
		slot, nextUnknown, dupErr := tracker.record(key, unknown)
		if dupErr != nil {
			return dupErr
		}
		unknown = nextUnknown
		var valErr error
		if slot >= 0 {
			rest, valErr = a.decodeSlot(slot, afterKey)
		} else {
			rest, valErr = cborSkipStringSlice(afterKey)
		}
		if valErr != nil {
			return valErr
		}
	}
	if len(rest) != 0 {
		return errInvalidCBOR
	}
	return nil
}

func (a *identityAttrValues) decodeSlot(slot int, data []byte) ([]byte, error) {
	if len(data) > 0 && data[0] == cborNullByte {
		a.presentMask |= uint8(1) << slot
		return data[1:], nil
	}
	major, n, rest, err := cborReadHead(data)
	if err != nil || major != cborMajorArray || n > uint64(len(rest)) {
		return nil, errInvalidCBOR
	}
	dst := slices.Grow(a.values[slot][:0], int(n)) //nolint:gosec // n <= uint64(len(rest)) checked above.
	for range n {
		elem, next, err := cborReadStringBytes(rest)
		if err != nil {
			return nil, err
		}
		dst = append(dst, string(elem))
		rest = next
	}
	a.values[slot] = dst
	a.presentMask |= uint8(1) << slot
	return rest, nil
}

func cborSkipStringSlice(data []byte) ([]byte, error) {
	if len(data) > 0 && data[0] == cborNullByte {
		return data[1:], nil
	}
	major, n, rest, err := cborReadHead(data)
	if err != nil || major != cborMajorArray || n > uint64(len(rest)) {
		return nil, errInvalidCBOR
	}
	for range n {
		_, next, err := cborReadStringBytes(rest)
		if err != nil {
			return nil, err
		}
		rest = next
	}
	return rest, nil
}

func trackUniqueUnknownKey(key []byte, stack [][]byte, overflow map[string]struct{}) ([][]byte, map[string]struct{}, error) {
	if overflow != nil {
		if _, dup := overflow[string(key)]; dup {
			return stack, overflow, errDuplicateCBORKey
		}
		overflow[string(key)] = struct{}{}
		return stack, overflow, nil
	}
	for _, prev := range stack {
		if bytes.Equal(prev, key) {
			return stack, overflow, errDuplicateCBORKey
		}
	}
	if len(stack) < cap(stack) {
		return append(stack, key), overflow, nil
	}
	m := make(map[string]struct{}, len(stack)+1)
	for _, prev := range stack {
		m[string(prev)] = struct{}{}
	}
	m[string(key)] = struct{}{}
	return stack, m, nil
}

func identityAttrSlot(key []byte) int {
	switch string(key) {
	case "objectclass":
		return identityAttrObjectClass
	case "samaccountname":
		return identityAttrSAMAccountName
	case "uidnumber":
		return identityAttrUIDNumber
	case "gidnumber":
		return identityAttrGIDNumber
	case "objectsid":
		return identityAttrObjectSID
	default:
		return -1
	}
}

func cborReadHead(data []byte) (byte, uint64, []byte, error) {
	if len(data) == 0 {
		return 0, 0, nil, errInvalidCBOR
	}
	major := data[0] >> cborMajorShift
	ai := data[0] & cborAddInfoMask
	rest := data[1:]
	switch {
	case ai <= cborAddInfoDirect:
		return major, uint64(ai), rest, nil
	case ai == cborAddInfoUint8:
		if len(rest) < 1 {
			return 0, 0, nil, errInvalidCBOR
		}
		return major, uint64(rest[0]), rest[1:], nil
	case ai == cborAddInfoUint16:
		if len(rest) < cborUint16Bytes {
			return 0, 0, nil, errInvalidCBOR
		}
		return major, uint64(binary.BigEndian.Uint16(rest[:cborUint16Bytes])), rest[cborUint16Bytes:], nil
	case ai == cborAddInfoUint32:
		if len(rest) < cborUint32Bytes {
			return 0, 0, nil, errInvalidCBOR
		}
		return major, uint64(binary.BigEndian.Uint32(rest[:cborUint32Bytes])), rest[cborUint32Bytes:], nil
	case ai == cborAddInfoUint64:
		if len(rest) < cborUint64Bytes {
			return 0, 0, nil, errInvalidCBOR
		}
		return major, binary.BigEndian.Uint64(rest[:cborUint64Bytes]), rest[cborUint64Bytes:], nil
	default:
		return 0, 0, nil, errInvalidCBOR
	}
}

func cborReadStringBytes(data []byte) ([]byte, []byte, error) {
	major, n, rest, err := cborReadHead(data)
	if err != nil || (major != cborMajorBytes && major != cborMajorText) {
		return nil, nil, errInvalidCBOR
	}
	if n > uint64(len(rest)) {
		return nil, nil, errInvalidCBOR
	}
	val := rest[:n]
	if major == cborMajorText && !utf8.Valid(val) {
		return nil, nil, errInvalidCBOR
	}
	return val, rest[n:], nil
}

func cborReadTime(data []byte) (time.Time, []byte, error) {
	if len(data) == 0 {
		return time.Time{}, nil, errInvalidCBOR
	}
	if data[0] == cborNullByte {
		return time.Time{}, data[1:], nil
	}
	if data[0]>>cborMajorShift == cborMajorTag {
		_, tag, rest, err := cborReadHead(data)
		if err != nil || tag != cborTagRFC3339 {
			return time.Time{}, nil, errInvalidCBOR
		}
		data = rest
	}
	raw, rest, err := cborReadStringBytes(data)
	if err != nil {
		return time.Time{}, nil, err
	}
	var parsed time.Time
	if err := parsed.UnmarshalText(raw); err != nil {
		return time.Time{}, nil, errInvalidCBOR
	}
	return parsed, rest, nil
}
