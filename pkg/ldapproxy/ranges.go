package ldapproxy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/otuschhoff/ldap/v3"
)

type attributeRange struct {
	base             string
	start, end       int
	ranged, terminal bool
}

func rangeAttribute(name string) (attributeRange, error) {
	base, option, ranged := strings.Cut(strings.ToLower(name), ";")
	if !ranged {
		return attributeRange{base: base}, nil
	}
	value, ok := strings.CutPrefix(option, "range=")
	left, right, found := strings.Cut(value, "-")
	if !ok || !found || len(left) > 7 || len(right) > 7 || left == "" || right == "" {
		return attributeRange{}, errors.New("unsupported attribute option")
	}
	start, err := strconv.Atoi(left)
	if err != nil || start < 0 || start > 8192 || strconv.Itoa(start) != left {
		return attributeRange{}, errors.New("invalid attribute range start")
	}
	if right == "*" {
		return attributeRange{base: base, start: start, ranged: true, terminal: true}, nil
	}
	end, err := strconv.Atoi(right)
	if err != nil || end < start || end > 8192 || strconv.Itoa(end) != right {
		return attributeRange{}, errors.New("invalid attribute range end")
	}
	return attributeRange{base: base, start: start, end: end, ranged: true}, nil
}

func entryInQuery(q Query, value string) bool {
	base, err := ldap.ParseDN(q.BaseDN)
	if err != nil {
		return false
	}
	dn, err := ldap.ParseDN(value)
	if err != nil || len(dn.RDNs) > 64 {
		return false
	}
	switch q.Scope {
	case 0:
		return base.EqualFold(dn)
	case 1:
		return len(dn.RDNs) == len(base.RDNs)+1 && base.AncestorOfFold(dn)
	default:
		return base.EqualFold(dn) || base.AncestorOfFold(dn)
	}
}

func attrValues(attr *ldap.EntryAttribute) [][]byte {
	if len(attr.ByteValues) != 0 {
		return attr.ByteValues
	}
	values := make([][]byte, len(attr.Values))
	for i, value := range attr.Values {
		values[i] = []byte(value)
	}
	return values
}

func completeRanges(ctx context.Context, session *readLease, q Query, result *ldap.SearchResult) error {
	if len(result.Referrals) != 0 {
		return denied(ldapResultUnwilling, "referrals are not followed by the proxy")
	}
	if len(result.Entries) > int(q.Size) {
		return denied(ldapResultSizeLimit, "upstream result exceeds requested size limit")
	}
	if err := validateResultControls(q.Page, result); err != nil {
		return err
	}
	var budget rangeBudget
	for _, entry := range result.Entries {
		if entry == nil || !entryInQuery(q, entry.DN) || len(entry.Attributes) > maxSearchAttrCount {
			return denied(ldapResultInsuffAcc, "upstream entry is outside the authorized query")
		}
		budget.bytes += len(entry.DN) + entryByteOverhead
		seen := make(map[string]bool)
		for _, attr := range entry.Attributes {
			if err := budget.completeAttribute(ctx, session, q, entry.DN, attr, seen); err != nil {
				return err
			}
		}
	}
	return nil
}

func validateResultControls(request *PageRequest, result *ldap.SearchResult) error {
	if request == nil && len(result.Controls) != 0 || len(result.Controls) > 1 {
		return denied(ldapResultCritExt, "unsupported upstream response controls")
	}
	if request == nil {
		return nil
	}
	if request.Size == 0 && len(result.Entries) != 0 {
		return denied(ldapResultProtocol, "paging abandonment returned entries")
	}
	page, ok := ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
	if !ok || page == nil || len(page.Cookie) > maxPagingCookieSize {
		return denied(ldapResultCritExt, "upstream did not return bounded paging state")
	}
	return nil
}

type rangeBudget struct {
	bytes, values, requests int
}

func (b *rangeBudget) account(chunk [][]byte) error {
	for _, value := range chunk {
		b.bytes += len(value) + valueByteOverhead
		b.values++
	}
	if b.bytes > MaxFrame-rangeFrameHeadroom || b.values > maxRangeValues {
		return denied(ldapResultAdminLimit, "complete result byte/value limit exceeded")
	}
	return nil
}

func (r attributeRange) within(requested attributeRange, count int) bool {
	return requested.ranged && requested.base == r.base && requested.start == r.start &&
		(requested.terminal || !r.terminal && r.end <= requested.end || r.terminal && count <= requested.end-requested.start+1)
}

func (r attributeRange) continues(base string, next, count int) bool {
	return r.ranged && r.base == base && r.start == next && (r.terminal || count == r.end-r.start+1 && count != 0)
}

func explicitAttribute(requested []string, name string, r attributeRange, count int) bool {
	if slices.Contains(requested, strings.ToLower(name)) {
		return true
	}
	if slices.Contains(requested, r.base) {
		return false
	}
	return slices.ContainsFunc(requested, func(name string) bool {
		candidate, err := rangeAttribute(name)
		return err == nil && r.within(candidate, count)
	})
}

func (b *rangeBudget) completeAttribute(ctx context.Context, session *readLease, q Query, dn string, attr *ldap.EntryAttribute, seen map[string]bool) error {
	if attr == nil {
		return denied(ldapResultProtocol, "invalid upstream attribute")
	}
	r, err := rangeAttribute(attr.Name)
	current := attrValues(attr)
	explicit := explicitAttribute(q.Attributes, attr.Name, r, len(current))
	if err != nil || !explicit && !slices.Contains(q.Attributes, r.base) || seen[r.base] {
		return denied(ldapResultInsuffAcc, "upstream returned an unrequested or duplicate attribute")
	}
	seen[r.base] = true
	if q.TypesOnly && len(current) != 0 {
		return denied(ldapResultProtocol, "upstream returned values for a types-only request")
	}
	if r.ranged && !q.TypesOnly && !r.terminal && len(current) != r.end-r.start+1 {
		return denied(ldapResultProtocol, "attribute range cardinality is incomplete")
	}
	b.bytes += len(attr.Name) + attrByteOverhead
	if budgetErr := b.account(current); budgetErr != nil {
		return budgetErr
	}
	if r.ranged && !explicit && !q.TypesOnly {
		current, err = b.finishRange(ctx, session, q, dn, r, current)
		if err != nil {
			return err
		}
		attr.Name = r.base
	}
	attr.ByteValues, attr.Values = current, nil
	return nil
}

func (b *rangeBudget) finishRange(ctx context.Context, session *readLease, q Query, dn string, r attributeRange, current [][]byte) ([][]byte, error) {
	if r.start != 0 {
		return nil, denied(ldapResultProtocol, "incomplete initial attribute range")
	}
	for !r.terminal {
		actual, added, err := b.nextRange(ctx, session, q.Time, dn, r)
		if err != nil {
			return nil, err
		}
		if err := b.account(added); err != nil {
			return nil, err
		}
		current = append(current, added...)
		r = actual
	}
	return current, nil
}

func (b *rangeBudget) nextRange(ctx context.Context, session *readLease, timeout int32, dn string, r attributeRange) (attributeRange, [][]byte, error) {
	if err := ctx.Err(); err != nil {
		return attributeRange{}, nil, fmt.Errorf("complete LDAP attribute range: %w", err)
	}
	b.requests++
	if b.requests > maxRangeRequests || r.end >= maxRangeValues {
		return attributeRange{}, nil, denied(ldapResultAdminLimit, "attribute range request limit exceeded")
	}
	next := r.end + 1
	name := r.base + ";range=" + strconv.Itoa(next) + "-*"
	request := ldap.NewSearchRequest(dn, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(timeout), false, "(objectClass=*)", []string{name}, nil)
	page, err := session.Search(ctx, request)
	if err != nil {
		return attributeRange{}, nil, err
	}
	chunk, err := rangeContinuation(page, dn)
	if err != nil {
		return attributeRange{}, nil, err
	}
	actual, err := rangeAttribute(chunk.Name)
	added := attrValues(chunk)
	if err != nil || !actual.continues(r.base, next, len(added)) {
		return attributeRange{}, nil, denied(ldapResultProtocol, "attribute range gap or malformed continuation")
	}
	return actual, added, nil
}

func rangeContinuation(page *ldap.SearchResult, owner string) (*ldap.EntryAttribute, error) {
	if page == nil || len(page.Entries) != 1 || page.Entries[0] == nil || len(page.Referrals) != 0 || len(page.Controls) != 0 {
		return nil, denied(ldapResultProtocol, "attribute range continuation is incomplete")
	}
	entry := page.Entries[0]
	if len(entry.Attributes) != 1 || entry.Attributes[0] == nil {
		return nil, denied(ldapResultProtocol, "attribute range continuation is incomplete")
	}
	dn, err := ldap.ParseDN(entry.DN)
	expected, expectedErr := ldap.ParseDN(owner)
	if err != nil || expectedErr != nil || !expected.EqualFold(dn) {
		return nil, denied(ldapResultInsuffAcc, "attribute range changed its owning object")
	}
	return entry.Attributes[0], nil
}
