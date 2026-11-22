package ldapproxy

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/ldappolicy"
)

// Query is a validated, bounded LDAP search request.
type Query struct {
	BaseDN                   string
	Scope, Deref, Size, Time int32
	TypesOnly                bool
	Attributes               []string
	Filter                   []byte
	Page                     *PageRequest
}

func trustedLocal(bound netip.Addr, peer net.Addr, enabled bool) bool {
	if !enabled || !bound.IsLoopback() {
		return false
	}
	host, _, err := net.SplitHostPort(peer.String())
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback() && ip.Zone() == ""
}

func query(data []byte) (Query, error) {
	var q Query
	base, rest, err := expected(data, 4)
	if err != nil {
		return q, err
	}
	q.BaseDN, err = text(base, 4096)
	if err != nil {
		return q, err
	}
	fields := []*int32{&q.Scope, &q.Deref, &q.Size, &q.Time}
	for index, field := range fields {
		tag := byte(2)
		if index < 2 {
			tag = 10
		}
		value, next, fieldErr := expected(rest, tag)
		if fieldErr != nil {
			return q, fieldErr
		}
		*field, fieldErr = integer(value)
		if fieldErr != nil {
			return q, fieldErr
		}
		rest = next
	}
	if q.Scope > 2 || q.Deref > 3 {
		return q, errors.New("unsupported search scope or dereferencing")
	}
	boolean, rest, err := expected(rest, 1)
	if err != nil || len(boolean) != 1 {
		return q, errors.New("invalid typesOnly")
	}
	q.TypesOnly = boolean[0] != 0
	filter, rest, err := take(rest)
	if err != nil || len(filter.encoded) > 32768 {
		return q, errors.New("invalid bounded search filter")
	}
	q.Filter = bytes.Clone(filter.encoded)
	attributes, rest, err := expected(rest, 0x30)
	if err != nil || len(rest) != 0 {
		return q, errors.New("invalid search attributes")
	}
	for len(attributes) > 0 {
		if len(q.Attributes) >= 128 {
			return q, denied(11, "search attribute limit exceeded")
		}
		value, next, err := expected(attributes, 4)
		if err != nil {
			return q, err
		}
		name, err := text(value, 128)
		if err != nil {
			return q, err
		}
		q.Attributes = append(q.Attributes, name)
		attributes = next
	}
	return q, nil
}

func (s *Server) restrict(q *Query) error {
	if q.Deref != 0 {
		return denied(53, "alias dereferencing is not supported by the bounded local policy")
	}
	dn, err := ldap.ParseDN(q.BaseDN)
	if err != nil || len(dn.RDNs) == 0 || len(dn.RDNs) > 64 {
		return denied(50, "search base is outside the trusted-local policy")
	}
	permitted := false
	for _, base := range s.bases {
		permitted = permitted || base.EqualFold(dn) || base.AncestorOfFold(dn)
	}
	if !permitted {
		return denied(50, "search base is outside the trusted-local policy")
	}
	if q.Size > 5000 || q.Time > 30 {
		return denied(11, "trusted-local query limits exceeded")
	}
	if q.Size == 0 {
		q.Size = 1000
	}
	if q.Time == 0 {
		q.Time = 5
	}
	var restricted []string
	if len(q.Attributes) == 0 {
		restricted = slices.Clone(s.attributes)
	}
	for _, attribute := range q.Attributes {
		name := strings.ToLower(attribute)
		switch name {
		case "*":
			restricted = append(restricted, s.attributes...)
		case "1.1":
		case "+":
			return denied(50, "operational wildcard attributes are not permitted")
		default:
			parsed, rangeErr := rangeAttribute(name)
			base := parsed.base
			if rangeErr != nil || !s.allowed[base] || ldappolicy.SensitiveAttribute(name) {
				return denied(50, "requested attribute is not permitted")
			}
			restricted = append(restricted, name)
		}
	}
	slices.Sort(restricted)
	q.Attributes = slices.Compact(restricted)
	if len(q.Attributes) == 0 {
		q.Attributes = []string{"1.1"}
	}
	filter, rest, err := take(q.Filter)
	if err != nil || len(rest) != 0 {
		return errors.New("invalid search filter")
	}
	nodes := 0
	return validateFilter(filter, 0, &nodes, func(name string) bool { return s.allowed[name] && !ldappolicy.SensitiveAttribute(name) })
}

func validateFilter(filter element, depth int, nodes *int, allow func(string) bool) error {
	*nodes++
	if depth > 16 || *nodes > 256 {
		return denied(11, "search filter complexity limit exceeded")
	}
	attribute := func(value []byte) error {
		name, err := text(value, 128)
		if err != nil || name == "" {
			return errors.New("invalid filter attribute")
		}
		if !allow(strings.ToLower(name)) {
			return denied(50, "filter attribute is not permitted")
		}
		return nil
	}
	switch filter.tag {
	case 0xa0, 0xa1, 0xa2:
		rest, count := filter.data, 0
		for len(rest) > 0 {
			child, next, err := take(rest)
			if err != nil {
				return err
			}
			if err := validateFilter(child, depth+1, nodes, allow); err != nil {
				return err
			}
			rest, count = next, count+1
		}
		if count == 0 || filter.tag == 0xa2 && count != 1 {
			return errors.New("invalid boolean filter")
		}
	case 0x87:
		return attribute(filter.data)
	case 0xa3, 0xa5, 0xa6, 0xa8:
		name, rest, err := expected(filter.data, 4)
		if err != nil {
			return err
		}
		if attributeErr := attribute(name); attributeErr != nil {
			return attributeErr
		}
		_, rest, err = expected(rest, 4)
		if err != nil || len(rest) != 0 {
			return errors.New("invalid assertion filter")
		}
	case 0xa4:
		name, rest, err := expected(filter.data, 4)
		if err != nil {
			return err
		}
		if attributeErr := attribute(name); attributeErr != nil {
			return attributeErr
		}
		parts, rest, err := expected(rest, 0x30)
		if err != nil || len(rest) != 0 || len(parts) == 0 {
			return errors.New("invalid substring filter")
		}
		initial, final := false, false
		for len(parts) > 0 {
			part, next, err := take(parts)
			if err != nil || part.tag < 0x80 || part.tag > 0x82 || final || part.tag == 0x80 && initial {
				return errors.New("invalid substring components")
			}
			initial, final = true, part.tag == 0x82
			parts = next
		}
	default:
		return denied(53, "unsupported LDAP filter")
	}
	return nil
}
