// Package ldaptransport establishes and bounds protected LDAP connections.
package ldaptransport

import (
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

func TestAdministrativeResponseModeDoesNotWidenProxyAuthority(t *testing.T) {
	reply := func(tag ber.Tag, code int64) []byte {
		packet := ber.NewSequence("LDAPMessage")
		packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(1), "id"))
		op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "result")
		op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
		op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
		packet.AppendChild(op)
		return packet.Bytes()
	}
	for _, tag := range []ber.Tag{
		ldap.ApplicationAddResponse, ldap.ApplicationModifyResponse, ldap.ApplicationDelResponse,
		ldap.ApplicationModifyDNResponse, ldap.ApplicationCompareResponse,
	} {
		if proxyResponseShape(reply(tag, 0)) == nil {
			t.Fatal("read-only proxy accepted an administrative result", tag)
		}
		allowed := tag == ldap.ApplicationAddResponse || tag == ldap.ApplicationModifyResponse
		if (boundedResponseShape(reply(tag, 0), true) == nil) != allowed {
			t.Fatal("administrative result scope differs", tag)
		}
		if boundedResponseShape(reply(tag, 65536), true) == nil {
			t.Fatal("administrative result code was truncated")
		}
	}
}
