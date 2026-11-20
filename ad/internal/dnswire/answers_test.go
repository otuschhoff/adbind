package dnswire

import (
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestAnswersPreservesOwnerClassOrderAndRawAliasPolicy(t *testing.T) {
	owner, err := dnsmessage.NewName("Host.Example.test.")
	if err != nil {
		t.Fatal(err)
	}
	other, err := dnsmessage.NewName("other.example.test.")
	if err != nil {
		t.Fatal(err)
	}
	record := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeA},
		Body:   &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}},
	}
	alias := dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: owner, Class: dnsmessage.ClassINET, Type: dnsmessage.TypeCNAME},
		Body:   &dnsmessage.CNAMEResource{CNAME: other},
	}
	wrongClass, wrongOwner, second := record, record, record
	wrongClass.Header.Class = dnsmessage.ClassCHAOS
	wrongOwner.Header.Name = other
	second.Body = &dnsmessage.AResource{A: [4]byte{192, 0, 2, 2}}
	message := &dnsmessage.Message{Answers: []dnsmessage.Resource{wrongClass, alias, record, wrongOwner, alias, second}}
	records, aliases := Answers(message, "host.example.test.", dnsmessage.TypeA)
	if len(records) != 2 || len(aliases) != 2 || records[0].Body != record.Body || records[1].Body != second.Body {
		t.Fatal("owner/class filtering, record order or raw duplicates changed", records, aliases)
	}
	records, aliases = Answers(message, "host.example.test.", dnsmessage.TypeCNAME)
	if len(records) != 2 || len(aliases) != 2 {
		t.Fatal("typed CNAME must also be data", records, aliases)
	}
	records, aliases = Answers(message, "missing.example.test.", dnsmessage.TypeA)
	if len(records) != 0 || len(aliases) != 0 {
		t.Fatal("cross-owner answers leaked", records, aliases)
	}
}
