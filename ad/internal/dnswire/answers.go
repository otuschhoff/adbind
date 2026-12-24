package dnswire

import (
	"strings"
	"unicode/utf8"

	"golang.org/x/net/dns/dnsmessage"
)

// equalBytesFold compares raw against owner case-insensitively without
// allocating a string or copying a 256-byte dnsmessage.Name on ASCII names.
func equalBytesFold(raw []byte, owner string) bool {
	if len(raw) != len(owner) {
		return false
	}
	for i, ca := range raw {
		cb := owner[i]
		if ca >= utf8.RuneSelf || cb >= utf8.RuneSelf {
			return strings.EqualFold(string(raw), owner)
		}
		if ca == cb {
			continue
		}
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// Answers selects one IN owner without interpreting aliases or negative proof.
// Strict and compatibility owners deliberately apply different policies to it.
func Answers(message *dnsmessage.Message, owner string, kind dnsmessage.Type) ([]dnsmessage.Resource, []dnsmessage.Resource) {
	if message == nil {
		return nil, nil
	}
	var records, aliases []dnsmessage.Resource
	for i := range message.Answers {
		resource := &message.Answers[i]
		name := &resource.Header.Name
		if resource.Header.Class != dnsmessage.ClassINET || !equalBytesFold(name.Data[:name.Length], owner) {
			continue
		}
		if resource.Header.Type == kind {
			records = append(records, *resource)
		}
		if resource.Header.Type == dnsmessage.TypeCNAME {
			aliases = append(aliases, *resource)
		}
	}
	return records, aliases
}
