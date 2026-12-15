package librarycontract

import (
	"errors"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

func ldapRequestID(packet *ber.Packet) (int64, error) {
	if len(packet.Children) < 2 {
		return 0, errors.New("invalid ldap fixture message")
	}
	id, ok := packet.Children[0].Value.(int64)
	if !ok {
		return 0, errors.New("invalid ldap fixture message id")
	}
	return id, nil
}

func ldapMessage(id int64, operation, controls *ber.Packet) []byte {
	message := ber.NewSequence("LDAPMessage")
	message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
	message.AppendChild(operation)
	if controls != nil {
		message.AppendChild(controls)
	}
	return message.Bytes()
}

func ldapEntry(id int64, dn string, attributes map[string][]string) []byte {
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "entry")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, dn, "dn"))
	sequence := ber.NewSequence("attributes")
	for name, values := range attributes {
		attribute := ber.NewSequence("attribute")
		attribute.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "name"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "values")
		for _, value := range values {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, value, "value"))
		}
		attribute.AppendChild(set)
		sequence.AppendChild(attribute)
	}
	entry.AppendChild(sequence)
	return ldapMessage(id, entry, nil)
}

func ldapDone(id, code int64, controls *ber.Packet) []byte {
	result := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "done")
	result.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matched"))
	result.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
	return ldapMessage(id, result, controls)
}
