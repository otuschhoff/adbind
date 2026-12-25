package ldapproxy

import (
	"bytes"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldappolicy"
	"github.com/otuschhoff/ldap/v3"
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
	if !enabled || !bound.IsLoopback() || peer == nil {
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
	base, rest, err := expected(data, berTagOctetString)
	if err != nil {
		return q, err
	}
	q.BaseDN, err = text(base, maxBaseDNLen)
	if err != nil {
		return q, err
	}
	rest, err = parseSearchLimits(rest, &q)
	if err != nil {
		return q, err
	}
	const (
		maxSearchScope = 2
		maxSearchDeref = 3
		maxFilterBytes = 32768
	)
	if q.Scope > maxSearchScope || q.Deref > maxSearchDeref {
		return q, errors.New("unsupported search scope or dereferencing")
	}
	boolean, rest, err := expected(rest, berTagBoolean)
	if err != nil || len(boolean) != 1 {
		return q, errors.New("invalid typesOnly")
	}
	q.TypesOnly = boolean[0] != 0
	filter, rest, err := take(rest)
	if err != nil || len(filter.encoded) > maxFilterBytes {
		return q, errors.New("invalid bounded search filter")
	}
	q.Filter = bytes.Clone(filter.encoded)
	attributes, rest, err := expected(rest, berTagSequence)
	if err != nil || len(rest) != 0 {
		return q, errors.New("invalid search attributes")
	}
	q.Attributes, err = parseSearchAttributes(attributes)
	return q, err
}

func parseSearchLimits(rest []byte, q *Query) ([]byte, error) {
	const enumLimitFieldCount = 2
	fields := [...]*int32{&q.Scope, &q.Deref, &q.Size, &q.Time}
	for index, field := range fields {
		tag := byte(berTagInteger)
		if index < enumLimitFieldCount {
			tag = berTagEnumerated
		}
		value, next, err := expected(rest, tag)
		if err != nil {
			return nil, err
		}
		*field, err = integer(value)
		if err != nil {
			return nil, err
		}
		rest = next
	}
	return rest, nil
}

func parseSearchAttributes(attributes []byte) ([]string, error) {
	var names []string
	for len(attributes) > 0 {
		if len(names) >= maxSearchAttrCount {
			return names, denied(ldapResultAdminLimit, "search attribute limit exceeded")
		}
		value, next, err := expected(attributes, berTagOctetString)
		if err != nil {
			return names, err
		}
		name, err := text(value, maxSearchAttrName)
		if err != nil {
			return names, err
		}
		names = append(names, name)
		attributes = next
	}
	return names, nil
}

func (s *Server) restrict(q *Query) error {
	if q.Deref != 0 {
		return denied(ldapResultUnwilling, "alias dereferencing is not supported by the bounded local policy")
	}
	const (
		maxDNComponents  = 64
		maxQuerySize     = 5000
		maxQueryTimeSec  = 30
		defaultQuerySize = 1000
		defaultQueryTime = 5
	)
	dn, err := ldap.ParseDN(q.BaseDN)
	if err != nil || len(dn.RDNs) == 0 || len(dn.RDNs) > maxDNComponents {
		return denied(ldapResultInsuffAcc, "search base is outside the trusted-local policy")
	}
	permitted := false
	for _, base := range s.bases {
		permitted = permitted || base.EqualFold(dn) || base.AncestorOfFold(dn)
	}
	if !permitted {
		return denied(ldapResultInsuffAcc, "search base is outside the trusted-local policy")
	}
	if q.Size > maxQuerySize || q.Time > maxQueryTimeSec {
		return denied(ldapResultAdminLimit, "trusted-local query limits exceeded")
	}
	if q.Size == 0 {
		q.Size = defaultQuerySize
	}
	if q.Time == 0 {
		q.Time = defaultQueryTime
	}
	if attrErr := s.restrictAttributes(q); attrErr != nil {
		return attrErr
	}
	filter, rest, err := take(q.Filter)
	if err != nil || len(rest) != 0 {
		return errors.New("invalid search filter")
	}
	nodes := 0
	return validateFilter(filter, 0, &nodes, func(name string) bool { return s.allowed[name] && !ldappolicy.SensitiveAttribute(name) })
}

func (s *Server) restrictAttributes(q *Query) error {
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
			return denied(ldapResultInsuffAcc, "operational wildcard attributes are not permitted")
		default:
			parsed, rangeErr := rangeAttribute(name)
			base := parsed.base
			if rangeErr != nil || !s.allowed[base] || ldappolicy.SensitiveAttribute(name) {
				return denied(ldapResultInsuffAcc, "requested attribute is not permitted")
			}
			restricted = append(restricted, name)
		}
	}
	slices.Sort(restricted)
	q.Attributes = slices.Compact(restricted)
	if len(q.Attributes) == 0 {
		q.Attributes = []string{"1.1"}
	}
	return nil
}

func validateFilter(filter element, depth int, nodes *int, allow func(string) bool) error {
	const (
		maxFilterDepth = 16
		maxFilterNodes = 256
	)
	*nodes++
	if depth > maxFilterDepth || *nodes > maxFilterNodes {
		return denied(ldapResultAdminLimit, "search filter complexity limit exceeded")
	}
	attribute := func(value []byte) error {
		name, err := text(value, maxSearchAttrName)
		if err != nil || name == "" {
			return errors.New("invalid filter attribute")
		}
		if !allow(strings.ToLower(name)) {
			return denied(ldapResultInsuffAcc, "filter attribute is not permitted")
		}
		return nil
	}
	switch filter.tag {
	case berTagFilterAnd, berTagFilterOr, berTagFilterNot:
		return validateBooleanFilter(filter, depth, nodes, allow)
	case berTagFilterPresent:
		return attribute(filter.data)
	case berTagFilterEq, berTagFilterGE, berTagFilterLE, berTagFilterApprox, berTagFilterSubstr:
		name, rest, err := expected(filter.data, berTagOctetString)
		if err != nil {
			return err
		}
		if attributeErr := attribute(name); attributeErr != nil {
			return attributeErr
		}
		if filter.tag == berTagFilterSubstr {
			return validateSubstringFilter(rest)
		}
		return validateAssertionValue(rest)
	default:
		return denied(ldapResultUnwilling, "unsupported LDAP filter")
	}
}

func validateBooleanFilter(filter element, depth int, nodes *int, allow func(string) bool) error {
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
	if count == 0 || filter.tag == berTagFilterNot && count != 1 {
		return errors.New("invalid boolean filter")
	}
	return nil
}

func validateAssertionValue(rest []byte) error {
	_, rest, err := expected(rest, berTagOctetString)
	if err != nil || len(rest) != 0 {
		return errors.New("invalid assertion filter")
	}
	return nil
}

func validateSubstringFilter(rest []byte) error {
	parts, rest, err := expected(rest, berTagSequence)
	if err != nil || len(rest) != 0 || len(parts) == 0 {
		return errors.New("invalid substring filter")
	}
	initial, final := false, false
	for len(parts) > 0 {
		part, next, err := take(parts)
		if err != nil || part.tag < berTagContext0 || part.tag > berTagContext2 || final || part.tag == berTagContext0 && initial {
			return errors.New("invalid substring components")
		}
		initial, final = true, part.tag == berTagContext2
		parts = next
	}
	return nil
}
