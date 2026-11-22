package ldapproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"slices"

	"github.com/go-ldap/ldap/v3"
)

// PageRequest contains a bounded LDAP paging size and continuation cookie.
type PageRequest struct {
	Size   uint32
	Cookie []byte
}

func pageControl(body []byte) (*PageRequest, error) {
	control, remaining, err := expected(body, 0x30)
	if err != nil || len(remaining) != 0 {
		return nil, denied(12, "only one paging control is supported")
	}
	oid, rest, err := expected(control, 4)
	if err != nil || string(oid) != ldap.ControlTypePaging {
		return nil, denied(12, "unsupported LDAP search control")
	}
	if len(rest) > 0 && rest[0] == 1 {
		_, rest, err = expected(rest, 1)
		if err != nil {
			return nil, err
		}
	}
	return decodePageValue(rest)
}

func decodePageValue(body []byte) (*PageRequest, error) {
	value, rest, err := expected(body, 4)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid paging value")
	}
	value, rest, err = expected(value, 0x30)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid paging sequence")
	}
	size, value, err := expected(value, 2)
	limit, sizeErr := integer(size)
	if err != nil || sizeErr != nil || limit < 0 || limit > 5000 {
		return nil, denied(11, "paging size exceeds policy limit")
	}
	cookie, rest, err := expected(value, 4)
	if err != nil || len(rest) != 0 || len(cookie) > 4096 {
		return nil, errors.New("invalid bounded paging cookie")
	}
	return &PageRequest{Size: uint32(limit), Cookie: bytes.Clone(cookie)}, nil
}

func queryKey(q Query) [32]byte {
	q.Page = nil
	request, err := upstreamRequest(q)
	if err != nil {
		return [32]byte{}
	}
	// Fields are length-framed to prevent ambiguous concatenation.
	var body []byte
	add := func(value []byte) bool {
		size := int64(len(value))
		if size > math.MaxUint32 || size < 0 {
			return false
		}
		body = binary.BigEndian.AppendUint32(body, uint32(size))
		body = append(body, value...)
		return true
	}
	if !add([]byte(request.BaseDN)) || !add(q.Filter) {
		return [32]byte{}
	}
	// Keep the existing query-key format: one octet per field except size.
	body = append(body, 0, 0, 0, 5,
		byte(q.Scope&0xff), byte(q.Deref&0xff), byte(q.Size>>8&0xff), byte(q.Size&0xff), byte(q.Time&0xff))
	var typesOnly byte
	if q.TypesOnly {
		typesOnly = 1
	}
	body = append(body, 0, 0, 0, 1, typesOnly)
	attrs := slices.Clone(q.Attributes)
	slices.Sort(attrs)
	for _, attr := range attrs {
		if !add([]byte(attr)) {
			return [32]byte{}
		}
	}
	return sha256.Sum256(body)
}
