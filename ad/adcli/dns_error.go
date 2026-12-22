package adcli

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/dns"
)

// DNSFailureSummary wraps a [*dns.Failure] with concise, actionable CLI
// context identifying the AD domain, Kerberos realm, query type, stage,
// server endpoint, and underlying cause.
type DNSFailureSummary struct {
	Domain    string
	Realm     string
	QueryType string
	Stage     string
	Server    netip.AddrPort
	Cause     error
	wrapped   error
}

// Error formats a concise, user-facing summary of the DNS failure.
func (s *DNSFailureSummary) Error() string {
	if s == nil {
		return "DNS lookup failed"
	}
	var target string
	switch {
	case s.Domain != "" && s.Realm != "":
		target = fmt.Sprintf("domain=%s realm=%s ", s.Domain, s.Realm)
	case s.Domain != "":
		target = fmt.Sprintf("domain=%s ", s.Domain)
	case s.Realm != "":
		target = fmt.Sprintf("realm=%s ", s.Realm)
	}
	return fmt.Sprintf("DNS lookup failed (%squery=%s stage=%s server=%s): %v",
		target, s.QueryType, s.Stage, s.Server, s.Cause)
}

// Unwrap returns the original error chain so errors.Is and errors.As preserve
// both sentinel errors and [*dns.Failure].
func (s *DNSFailureSummary) Unwrap() error {
	if s == nil {
		return nil
	}
	return s.wrapped
}

// SummarizeDNSFailure inspects err for a [*dns.Failure] with a valid Server
// endpoint. When found, it returns a [*DNSFailureSummary] wrapping err;
// otherwise it returns err unchanged.
func SummarizeDNSFailure(err error, domain, realm string) error {
	if err == nil {
		return nil
	}
	failure, ok := errors.AsType[*dns.Failure](err)
	if !ok || failure == nil || !failure.Server.IsValid() {
		return err
	}
	return &DNSFailureSummary{
		Domain:    strings.TrimSpace(domain),
		Realm:     strings.TrimSpace(realm),
		QueryType: formatDNSQueryType(failure.Kind),
		Stage:     failure.Stage,
		Server:    failure.Server,
		Cause:     failure.Cause,
		wrapped:   err,
	}
}

func formatDNSQueryType(kind dnsmessage.Type) string {
	switch kind { //nolint:exhaustive // Default handles uncommon/numeric DNS RR types.
	case dnsmessage.TypeA:
		return "A"
	case dnsmessage.TypeAAAA:
		return "AAAA"
	case dnsmessage.TypeSRV:
		return "SRV"
	case dnsmessage.TypeCNAME:
		return "CNAME"
	case dnsmessage.TypeTXT:
		return "TXT"
	case dnsmessage.TypeNS:
		return "NS"
	case dnsmessage.TypeSOA:
		return "SOA"
	case dnsmessage.TypePTR:
		return "PTR"
	case dnsmessage.TypeMX:
		return "MX"
	default:
		return fmt.Sprintf("TYPE%d", kind)
	}
}
