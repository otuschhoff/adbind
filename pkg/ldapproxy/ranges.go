package ldapproxy

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

func rangeAttribute(name string) (base string, start, end int, ranged, terminal bool, err error) {
	base, option, ranged := strings.Cut(strings.ToLower(name), ";")
	if !ranged {
		return base, 0, 0, false, false, nil
	}
	value, ok := strings.CutPrefix(option, "range=")
	left, right, found := strings.Cut(value, "-")
	if !ok || !found || len(left) > 7 || len(right) > 7 || left == "" || right == "" {
		return "", 0, 0, false, false, errors.New("unsupported attribute option")
	}
	start, err = strconv.Atoi(left)
	if err != nil || start < 0 || start > 8192 || strconv.Itoa(start) != left {
		return "", 0, 0, false, false, errors.New("invalid attribute range start")
	}
	terminal = right == "*"
	if !terminal {
		end, err = strconv.Atoi(right)
		if err != nil || end < start || end > 8192 || strconv.Itoa(end) != right {
			return "", 0, 0, false, false, errors.New("invalid attribute range end")
		}
	}
	return base, start, end, true, terminal, nil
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
		return denied(53, "referrals are not followed by the proxy")
	}
	if len(result.Entries) > int(q.Size) {
		return denied(4, "upstream result exceeds requested size limit")
	}
	if q.Page == nil && len(result.Controls) != 0 || len(result.Controls) > 1 {
		return denied(12, "unsupported upstream response controls")
	}
	if q.Page != nil {
		if q.Page.Size == 0 && len(result.Entries) != 0 {
			return denied(2, "paging abandonment returned entries")
		}
		page, ok := ldap.FindControl(result.Controls, ldap.ControlTypePaging).(*ldap.ControlPaging)
		if !ok || len(page.Cookie) > 4096 {
			return denied(12, "upstream did not return bounded paging state")
		}
	}
	budget, values, requests := 0, 0, 0
	for _, entry := range result.Entries {
		if entry == nil || !entryInQuery(q, entry.DN) || len(entry.Attributes) > 128 {
			return denied(50, "upstream entry is outside the authorized query")
		}
		budget += len(entry.DN) + 32
		seen := make(map[string]bool)
		for _, attr := range entry.Attributes {
			if attr == nil {
				return denied(2, "invalid upstream attribute")
			}
			base, start, end, ranged, terminal, err := rangeAttribute(attr.Name)
			explicit := slices.Contains(q.Attributes, strings.ToLower(attr.Name))
			full := slices.Contains(q.Attributes, base)
			if !full {
				for _, requested := range q.Attributes {
					name, first, last, hasRange, final, rangeErr := rangeAttribute(requested)
					if rangeErr == nil && hasRange && name == base && first == start && (final || !terminal && end <= last || terminal && len(attrValues(attr)) <= last-first+1) {
						explicit = true
					}
				}
			}
			if err != nil || !explicit && !full || seen[base] {
				return denied(50, "upstream returned an unrequested or duplicate attribute")
			}
			seen[base] = true
			current := attrValues(attr)
			if q.TypesOnly && len(current) != 0 {
				return denied(2, "upstream returned values for a types-only request")
			}
			if ranged && !q.TypesOnly && !terminal && len(current) != end-start+1 {
				return denied(2, "attribute range cardinality is incomplete")
			}
			account := func(chunk [][]byte) error {
				for _, value := range chunk {
					budget += len(value) + 8
					values++
				}
				if budget > MaxFrame-4096 || values > 8192 {
					return denied(11, "complete result byte/value limit exceeded")
				}
				return nil
			}
			budget += len(attr.Name) + 16
			if err := account(current); err != nil {
				return err
			}
			if ranged && !explicit && !q.TypesOnly {
				if start != 0 || !terminal && len(current) != end-start+1 {
					return denied(2, "incomplete initial attribute range")
				}
				for !terminal {
					if err := ctx.Err(); err != nil {
						return err
					}
					requests++
					if requests > 32 || end >= 8192 {
						return denied(11, "attribute range request limit exceeded")
					}
					next := end + 1
					name := base + ";range=" + strconv.Itoa(next) + "-*"
					request := ldap.NewSearchRequest(entry.DN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, int(q.Time), false, "(objectClass=*)", []string{name}, nil)
					page, err := session.Search(ctx, request)
					if err != nil {
						return err
					}
					if page == nil || len(page.Entries) != 1 || page.Entries[0] == nil || len(page.Referrals) != 0 || len(page.Controls) != 0 || len(page.Entries[0].Attributes) != 1 || page.Entries[0].Attributes[0] == nil {
						return denied(2, "attribute range continuation is incomplete")
					}
					dn, err := ldap.ParseDN(page.Entries[0].DN)
					expected, expectedErr := ldap.ParseDN(entry.DN)
					if err != nil || expectedErr != nil || !expected.EqualFold(dn) {
						return denied(50, "attribute range changed its owning object")
					}
					chunk := page.Entries[0].Attributes[0]
					actual, first, last, hasRange, final, err := rangeAttribute(chunk.Name)
					added := attrValues(chunk)
					if err != nil || !hasRange || actual != base || first != next || !final && len(added) != last-first+1 || len(added) == 0 && !final {
						return denied(2, "attribute range gap or malformed continuation")
					}
					if err := account(added); err != nil {
						return err
					}
					current = append(current, added...)
					end, terminal = last, final
				}
				attr.Name = base
			}
			attr.ByteValues, attr.Values = current, nil
		}
	}
	return nil
}
