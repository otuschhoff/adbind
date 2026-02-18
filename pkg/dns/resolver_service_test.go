package dns

import (
	"context"
	"net"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

type stubResolver struct {
	lastLookupHost string
}

func (s *stubResolver) LookupSRV(ctx context.Context, service string) (string, []*net.SRV, error) {
	_ = ctx
	if service == "_ldap._tcp.example.com" {
		return service, []*net.SRV{{Target: "dc1.example.com.", Port: 389, Priority: 0, Weight: 100}}, nil
	}
	return "", nil, &net.DNSError{Err: "no such host", Name: service, IsNotFound: true}
}

func (s *stubResolver) LookupHost(ctx context.Context, hostname string) ([]string, error) {
	_ = ctx
	s.lastLookupHost = hostname
	if hostname == "example.com" {
		return []string{"192.0.2.10", "2001:db8::10"}, nil
	}
	if hostname == "host.example.com" {
		return []string{"192.0.2.20"}, nil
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

	var msg dnsmessage.Message
	if err := msg.Unpack(respBytes); err != nil {
		t.Fatalf("failed to unpack response message: %v", err)
	}
	if len(msg.Answers) == 0 {
		t.Fatalf("expected at least one answer")
	}
	ansHeader := msg.Answers[0].Header
	if ansHeader.Type != dnsmessage.TypeA {
		t.Fatalf("expected A answer, got %v", ansHeader.Type)
	}

	ansBody, ok := msg.Answers[0].Body.(*dnsmessage.AResource)
	if !ok {
		t.Fatalf("expected A resource body, got %T", msg.Answers[0].Body)
	}
	if net.IP(ansBody.A[:]).String() != "192.0.2.10" {
		t.Fatalf("expected A answer 192.0.2.10, got %s", net.IP(ansBody.A[:]).String())
	}
}

func TestHandleDNSQuery_A_ShortNameUsesPrimaryDomain(t *testing.T) {
	oldPrimary := GetPrimaryDNSDomain()
	oldDefault := GetDefaultLookupDomain()
	defer func() {
		SetPrimaryDNSDomain(oldPrimary)
		SetDefaultLookupDomain(oldDefault)
	}()

	SetPrimaryDNSDomain("example.com")
	SetDefaultLookupDomain("")

	stub := &stubResolver{}
	svc := &ResolverService{resolver: stub}
	query := makeQuery(t, "host.", dnsmessage.TypeA)

	respBytes, err := svc.handleDNSQuery(query)
	if err != nil {
		t.Fatalf("handleDNSQuery failed: %v", err)
	}

	if stub.lastLookupHost != "host.example.com" {
		t.Fatalf("expected shortname to expand to host.example.com, got %s", stub.lastLookupHost)
	}

	var msg dnsmessage.Message
	if err := msg.Unpack(respBytes); err != nil {
		t.Fatalf("failed to unpack response message: %v", err)
	}
	if len(msg.Answers) == 0 {
		t.Fatalf("expected at least one answer")
	}
	if msg.Answers[0].Header.Type != dnsmessage.TypeA {
		t.Fatalf("expected A answer, got %v", msg.Answers[0].Header.Type)
	}
}
