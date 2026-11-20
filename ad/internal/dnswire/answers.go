package dnswire

import (
	"strings"

	"golang.org/x/net/dns/dnsmessage"
)

// Answers selects one IN owner without interpreting aliases or negative proof.
// Strict and compatibility owners deliberately apply different policies to it.
func Answers(message *dnsmessage.Message, owner string, kind dnsmessage.Type) ([]dnsmessage.Resource, []dnsmessage.Resource) {
	var records, aliases []dnsmessage.Resource
	for _, resource := range message.Answers {
		if resource.Header.Class != dnsmessage.ClassINET || !strings.EqualFold(resource.Header.Name.String(), owner) {
			continue
		}
		if resource.Header.Type == kind {
			records = append(records, resource)
		}
		if resource.Header.Type == dnsmessage.TypeCNAME {
			aliases = append(aliases, resource)
		}
	}
	return records, aliases
}
