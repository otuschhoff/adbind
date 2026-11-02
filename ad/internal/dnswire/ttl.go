package dnswire

import (
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// AnswerTTL bounds positive, alias-only and SOA-backed negative evidence.
// It does not retain answers or select a cache policy.
func AnswerTTL(message *dnsmessage.Message, negativeLimit time.Duration) time.Duration {
	if len(message.Questions) != 1 {
		return 0
	}
	minimum := uint32(^uint32(0))
	positive, alias := false, false
	for _, record := range message.Answers {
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
	var negative uint32
	for _, record := range message.Authorities {
		if soa, ok := record.Body.(*dnsmessage.SOAResource); ok {
			zone := strings.ToLower(record.Header.Name.String())
			query := strings.ToLower(message.Questions[0].Name.String())
			for _, answer := range message.Answers {
				if cname, ok := answer.Body.(*dnsmessage.CNAMEResource); ok {
					query = strings.ToLower(cname.CNAME.String())
				}
			}
			if zone != "." && query != zone && !strings.HasSuffix(query, "."+zone) {
				continue
			}
			negative = min(record.Header.TTL, soa.MinTTL)
			break
		}
	}
	negative = min(negative, minimum)
	if negativeLimit <= 0 {
		return 0
	}
	return min(time.Duration(negative)*time.Second, negativeLimit)
}
