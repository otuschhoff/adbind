package dns

import (
	"context"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

type stubResolver struct{}

func (s *stubResolver) LookupSRV(ctx context.Context, service string) (string, []*net.SRV, error) {
	_ = ctx
	if service == "_ldap._tcp.example.com" {
		return service, []*net.SRV{{Target: "dc1.example.com.", Port: 389, Priority: 0, Weight: 100}}, nil
	}
	return "", nil, &net.DNSError{Err: "no such host", Name: service, IsNotFound: true}
}

func (s *stubResolver) LookupHost(ctx context.Context, hostname string) ([]string, error) {
	_ = ctx
	if hostname == "example.com" {
		return []string{"192.0.2.10", "2001:db8::10"}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: hostname, IsNotFound: true}
}

func (s *stubResolver) LookupAddr(ctx context.Context, ipAddr string) ([]string, error) {
	_ = ctx
	if ipAddr == "192.0.2.10" {
		return []string{"host.example.com."}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: ipAddr, IsNotFound: true}
}

func (s *stubResolver) GetServerTierManager() ServerTierManager { return nil }

func makeQuery(t *testing.T, qName string, qType dnsmessage.Type) []byte {
	t.Helper()
	name, err := dnsmessage.NewName(qName)
	if err != nil {
		t.Fatalf("failed to create dns name: %v", err)
	}
	builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: 1234, RecursionDesired: true})
	builder.EnableCompression()
	if err := builder.StartQuestions(); err != nil {
		t.Fatalf("failed to start question section: %v", err)
	}
	if err := builder.Question(dnsmessage.Question{Name: name, Type: qType, Class: dnsmessage.ClassINET}); err != nil {
		t.Fatalf("failed to write question: %v", err)
	}
	msg, err := builder.Finish()
	if err != nil {
		t.Fatalf("failed to build query: %v", err)
	}
	return msg
}

func TestReverseLookupNameToIP(t *testing.T) {
	ip, err := reverseLookupNameToIP("10.2.0.192.in-addr.arpa.")
	if err != nil {
		t.Fatalf("expected valid reverse lookup name, got error: %v", err)
	}
	if ip != "192.0.2.10" {
		t.Fatalf("expected ip 192.0.2.10, got %s", ip)
	}
}

func TestHandleDNSQuery_A(t *testing.T) {
	svc := &ResolverService{resolver: &stubResolver{}}
	query := makeQuery(t, "example.com.", dnsmessage.TypeA)

	respBytes, err := svc.handleDNSQuery(query)
	if err != nil {
		t.Fatalf("handleDNSQuery failed: %v", err)
	}

	var parser dnsmessage.Parser
	hdr, err := parser.Start(respBytes)
	if err != nil {
		t.Fatalf("failed to parse response header: %v", err)
	}
	if !hdr.Response {
		t.Fatalf("expected response flag set")
	}
	if hdr.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("expected success response code, got %v", hdr.RCode)
	}

	if _, err := parser.Question(); err != nil {
		t.Fatalf("failed to parse question: %v", err)
	}
	ansHeader, err := parser.AnswerHeader()
	if err != nil {
		t.Fatalf("failed to parse answer header: %v", err)
	}
	if ansHeader.Type != dnsmessage.TypeA {
		t.Fatalf("expected A answer, got %v", ansHeader.Type)
	}
}
