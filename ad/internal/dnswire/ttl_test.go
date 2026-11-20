package dnswire

import (
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestAnswerLifetimeBounds(t *testing.T) {
	for _, test := range []struct {
		name        string
		rcode       dnsmessage.RCode
		alias       bool
		aliasTTL    uint32
		authority   bool
		header, min uint32
		want        time.Duration
	}{
		{"alias-only", dnsmessage.RCodeSuccess, true, 3, false, 0, 0, 3 * time.Second},
		{"zero-alias", dnsmessage.RCodeSuccess, true, 0, false, 0, 0, 0},
		{"soa-header", dnsmessage.RCodeNameError, false, 0, true, 2, 300, 2 * time.Second},
		{"soa-minimum", dnsmessage.RCodeSuccess, false, 0, true, 300, 2, 2 * time.Second},
		{"negative-cap", dnsmessage.RCodeNameError, false, 0, true, 300, 90, time.Minute},
		{"alias-negative", dnsmessage.RCodeNameError, true, 3, true, 300, 90, 3 * time.Second},
		{"alias-nodata", dnsmessage.RCodeSuccess, true, 3, true, 300, 90, 3 * time.Second},
		{"zero-negative", dnsmessage.RCodeNameError, false, 0, true, 300, 0, 0},
		{"no-evidence", dnsmessage.RCodeNameError, false, 0, false, 0, 0, 0},
		{"servfail", dnsmessage.RCodeServerFailure, false, 0, true, 300, 300, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			message := &dnsmessage.Message{
				Header:    dnsmessage.Header{RCode: test.rcode},
				Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("source.example.test."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
			}

			if test.alias {
				message.Answers = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: message.Questions[0].Name, Type: dnsmessage.TypeCNAME, TTL: test.aliasTTL},
					Body:   &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("target.example.test.")},
				}}
			}
			if test.authority {
				message.Authorities = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName("example.test."), Type: dnsmessage.TypeSOA, TTL: test.header},
					Body:   &dnsmessage.SOAResource{MinTTL: test.min},
				}}
			}
			if got := AnswerTTL(message, time.Minute); got != test.want {
				t.Fatal(got, "want", test.want)
			}
		})
	}
}

func TestNegativeLifetimeUsesFirstAuthorityForTerminalAlias(t *testing.T) {
	source := dnsmessage.MustNewName("source.example.")
	target := dnsmessage.MustNewName("target.other.example.")
	soa := func(zone string, ttl uint32) dnsmessage.Resource {
		return dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(zone), Type: dnsmessage.TypeSOA, TTL: ttl},
			Body:   &dnsmessage.SOAResource{MinTTL: ttl},
		}
	}
	message := &dnsmessage.Message{
		Header:    dnsmessage.Header{RCode: dnsmessage.RCodeNameError},
		Questions: []dnsmessage.Question{{Name: source, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: source, Type: dnsmessage.TypeCNAME, TTL: 30},
			Body:   &dnsmessage.CNAMEResource{CNAME: target},
		}},
		Authorities: []dnsmessage.Resource{
			soa("unrelated.example.", 1),
			soa("OTHER.EXAMPLE.", 20),
			soa(".", 2),
		},
	}
	if got := AnswerTTL(message, time.Minute); got != 20*time.Second {
		t.Fatalf("negative lifetime = %v, want 20s", got)
	}
}
