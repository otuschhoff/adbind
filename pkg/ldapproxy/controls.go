package ldapproxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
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
		var crit []byte
		crit, rest, err = expected(rest, berTagBoolean)
		// RFC 4511 §4.1.11 / X.690 §8.2: BER BOOLEAN content MUST be 1 byte.
		if err != nil || len(crit) != 1 {
			return nil, errors.New("invalid paging criticality")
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
	// Stream length-framed fields directly into SHA-256 to prevent ambiguous
	// concatenation while avoiding an intermediate heap buffer.
	hasher := sha256.New()
	var lenBuf [4]byte
	writeLen := func(n int) bool {
		if n < 0 || int64(n) > math.MaxUint32 {
			return false
		}
		binary.BigEndian.PutUint32(lenBuf[:], uint32(n))
		_, _ = hasher.Write(lenBuf[:])
		return true
	}
	if !writeLen(len(request.BaseDN)) {
		return [32]byte{}
	}
	_, _ = io.WriteString(hasher, request.BaseDN)
	if !writeLen(len(q.Filter)) {
		return [32]byte{}
	}
	_, _ = hasher.Write(q.Filter)
	// Keep the existing query-key format: one octet per field except size.
	const (
		queryKeyParamBytes = 5
		byteMask           = 0xff
	)
	var typesOnly byte
	if q.TypesOnly {
		typesOnly = 1
	}
	params := [...]byte{
		0, 0, 0, queryKeyParamBytes,
		byte(q.Scope & byteMask), byte(q.Deref & byteMask), byte(q.Size >> berOctetBits & byteMask), byte(q.Size & byteMask), byte(q.Time & byteMask),
		0, 0, 0, 1, typesOnly,
	}
	_, _ = hasher.Write(params[:])
	attrs := slices.Clone(q.Attributes)
	slices.Sort(attrs)
	for _, attr := range attrs {
		if !writeLen(len(attr)) {
			return [32]byte{}
		}
		_, _ = io.WriteString(hasher, attr)
	}
	var sum [32]byte
	hasher.Sum(sum[:0])
	return sum
}
