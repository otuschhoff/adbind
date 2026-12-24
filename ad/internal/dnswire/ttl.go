package dnswire

import (
	"math"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// AnswerTTL bounds positive, alias-only and SOA-backed negative evidence.
// It does not retain answers or select a cache policy.
func AnswerTTL(message *dnsmessage.Message, negativeLimit time.Duration) time.Duration {
	if message == nil || len(message.Questions) != 1 {
		return 0
	}
	minimum := uint32(math.MaxUint32)
	positive, alias := false, false
	for i := range message.Answers {
		record := &message.Answers[i]
		if record.Header.Type == message.Questions[0].Type {
			positive = true
		}
		alias = alias || record.Header.Type == dnsmessage.TypeCNAME
		if record.Header.TTL < minimum {
			minimum = record.Header.TTL
		}
	}
	// Alias-only questions have their own lifetime; SOA-backed alias negatives
	// must still use the negative evidence and its configured upper bound.
	if alias && !positive && len(message.Authorities) == 0 {
		positive = true
	}
	if message.RCode == dnsmessage.RCodeSuccess && positive {
		return time.Duration(minimum) * time.Second
	}
	if message.RCode != dnsmessage.RCodeSuccess && message.RCode != dnsmessage.RCodeNameError {
		return 0
	}
	negative := min(negativeTTL(message), minimum)
	if negativeLimit <= 0 {
		return 0
	}
	return min(time.Duration(negative)*time.Second, negativeLimit)
}

func negativeTTL(message *dnsmessage.Message) uint32 {
	var query string
	var haveQuery bool
	for i := range message.Authorities {
		record := &message.Authorities[i]
		soa, ok := record.Body.(*dnsmessage.SOAResource)
		if !ok || soa == nil || record.Header.Name.Length == 0 {
			continue
		}
		if !haveQuery {
			query = negativeName(message)
			haveQuery = true
		}
		rawZone := record.Header.Name.String()
		if rawZone == "." || matchesDomainFold(query, strings.TrimSuffix(rawZone, ".")) {
			return min(record.Header.TTL, soa.MinTTL)
		}
	}
	return 0
}

func negativeName(message *dnsmessage.Message) string {
	query := message.Questions[0].Name.String()
	for i := range message.Answers {
		if cname, ok := message.Answers[i].Body.(*dnsmessage.CNAMEResource); ok && cname != nil {
			query = cname.CNAME.String()
		}
	}
	return query
}
