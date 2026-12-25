package ldapproxy

import (
	"context"
	"errors"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

func proxyError(err error) (uint16, string) {
	if policy, ok := errors.AsType[*refusal](err); ok {
		return policy.code, policy.message
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return ldapResultTimeEx, "directory request deadline or cancellation"
	}
	const maxForwardedLDAPResult = 80
	var upstream *ldap.Error
	if errors.As(err, &upstream) && upstream.ResultCode > 0 && upstream.ResultCode <= maxForwardedLDAPResult {
		return upstream.ResultCode, "upstream LDAP search failed"
	}
	return ldapResultUnavail, "protected directory search is unavailable"
}

func searchResult(id int32, result *ldap.SearchResult, cookie []byte) ([]byte, error) {
	if result == nil {
		return nil, denied(ldapResultUnavail, "upstream LDAP search returned nil result")
	}
	var output []byte
	for _, entry := range result.Entries {
		if entry == nil {
			return nil, denied(ldapResultUnavail, "upstream LDAP search returned nil entry")
		}
		op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, berAppTagSearchEntry, nil, "SearchResultEntry")
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, entry.DN, "objectName"))
		list := ber.NewSequence("attributes")
		for _, attr := range entry.Attributes {
			if attr == nil {
				return nil, denied(ldapResultUnavail, "upstream LDAP search returned nil attribute")
			}
			attribute := ber.NewSequence("attribute")
			attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, attr.Name, "type"))
			values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
			for _, value := range attr.ByteValues {
				values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(value), "value"))
			}
			attribute.AppendChild(values)
			list.AppendChild(attribute)
		}
		op.AppendChild(list)
		output = append(output, envelope(id, op).Bytes()...)
		if len(output) > MaxFrame-rangeFrameHeadroom {
			return nil, denied(ldapResultAdminLimit, "encoded complete result exceeds byte budget")
		}
	}
	done := resultPacket(id, berTagSearchDone, ldapResultSuccess, "", "")
	if len(result.Controls) > 1 {
		return nil, denied(ldapResultCritExt, "unsupported upstream response controls")
	}
	if len(result.Controls) == 1 {
		page, ok := result.Controls[0].(*ldap.ControlPaging)
		if !ok || page == nil {
			return nil, denied(ldapResultCritExt, "unsupported upstream response controls")
		}
		control := ldap.NewControlPaging(page.PagingSize)
		control.SetCookie(cookie)
		controls := ber.Encode(ber.ClassContext, ber.TypeConstructed, 0, nil, "controls")
		controls.AppendChild(control.Encode())
		done.AppendChild(controls)
	}
	output = append(output, done.Bytes()...)
	if len(output) > MaxFrame {
		return nil, denied(ldapResultAdminLimit, "complete result exceeds wire byte budget")
	}
	return output, nil
}
