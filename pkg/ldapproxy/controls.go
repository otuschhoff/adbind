package ldapproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"slices"

	"github.com/otuschhoff/ldap/v3"
)

// PageRequest contains a bounded LDAP paging size and continuation cookie.
type PageRequest struct {
	Size   uint32
	Cookie []byte
}

func pageControl(body []byte) (*PageRequest, error) {
	control, remaining, err := expected(body, berTagSequence)
	if err != nil || len(remaining) != 0 {
		return nil, denied(ldapResultCritExt, "only one paging control is supported")
	}
	oid, rest, err := expected(control, berTagOctetString)
	if err != nil || string(oid) != ldap.ControlTypePaging {
		return nil, denied(ldapResultCritExt, "unsupported LDAP search control")
	}
	if len(rest) > 0 && rest[0] == berTagBoolean {
		_, rest, err = expected(rest, berTagBoolean)
		if err != nil {
			return nil, err
		}
	}
	return decodePageValue(rest)
}

func decodePageValue(body []byte) (*PageRequest, error) {
	const maxPagingSize = 5000
	value, rest, err := expected(body, berTagOctetString)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid paging value")
	}
	value, rest, err = expected(value, berTagSequence)
	if err != nil || len(rest) != 0 {
		return nil, errors.New("invalid paging sequence")
	}
	size, value, err := expected(value, berTagInteger)
	limit, sizeErr := integer(size)
	if err != nil || sizeErr != nil || limit < 0 || limit > maxPagingSize {
		return nil, denied(ldapResultAdminLimit, "paging size exceeds policy limit")
	}
	cookie, rest, err := expected(value, berTagOctetString)
	if err != nil || len(rest) != 0 || len(cookie) > maxPagingCookieSize {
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
	const (
		queryKeyParamBytes = 5
		byteMask           = 0xff
	)
	body = append(body, 0, 0, 0, queryKeyParamBytes,
		byte(q.Scope&byteMask), byte(q.Deref&byteMask), byte(q.Size>>berOctetBits&byteMask), byte(q.Size&byteMask), byte(q.Time&byteMask))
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
