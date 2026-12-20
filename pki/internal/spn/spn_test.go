package spn

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

func mustDNSName(t *testing.T, name string) dnsmessage.Name {
	t.Helper()
	n, err := dnsmessage.NewName(strings.TrimSuffix(name, ".") + ".")
	if err != nil {
		t.Fatalf("NewName(%q): %v", name, err)
	}
	return n
}

func startMockDNSServer(t *testing.T, cnameMap map[string][]struct{ owner, target string }) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var req dnsmessage.Message
			if err := req.Unpack(buf[:n]); err != nil || len(req.Questions) == 0 {
				continue
			}
			q := req.Questions[0]
			records := cnameMap[normalizeDNSName(q.Name.String())]

			resp := dnsmessage.Message{
				Header: dnsmessage.Header{
					ID:                 req.ID,
					Response:           true,
					RecursionDesired:   req.RecursionDesired,
					RecursionAvailable: true,
				},
				Questions: []dnsmessage.Question{q},
			}
			for _, rec := range records {
				resp.Answers = append(resp.Answers, dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{
						Name:  mustDNSName(t, rec.owner),
						Type:  dnsmessage.TypeCNAME,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.CNAMEResource{
						CNAME: mustDNSName(t, rec.target),
					},
				})
			}
			packed, err := resp.Pack()
			if err != nil {
				continue
			}
			_, _ = pc.WriteTo(packed, addr)
		}
	}()

	return pc.LocalAddr().String()
}

func TestResolveCNAMEChainMultiHop(t *testing.T) {
	srv := startMockDNSServer(t, map[string][]struct{ owner, target string }{
		"pki.example.com": {
			{owner: "pki.example.com", target: "pki-vip.example.com"},
			{owner: "pki-vip.example.com", target: "ca01.example.com"},
		},
	})

	got := resolveCNAMEChainWithServers(context.Background(), "pki.example.com", []string{srv}, nil, nil)
	want := []string{"pki-vip.example.com", "ca01.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("resolveCNAMEChain = %v, want %v", got, want)
	}
}

func TestResolveCNAMEChainIterativeHops(t *testing.T) {
	// Server only returns one CNAME hop per query.
	srv := startMockDNSServer(t, map[string][]struct{ owner, target string }{
		"pki.example.com":     {{owner: "pki.example.com", target: "hop1.example.com"}},
		"hop1.example.com":    {{owner: "hop1.example.com", target: "hop2.example.com"}},
		"hop2.example.com":    {{owner: "hop2.example.com", target: "real-ca.example.com"}},
		"real-ca.example.com": nil,
	})

	got := resolveCNAMEChainWithServers(context.Background(), "pki.example.com", []string{srv}, nil, nil)
	want := []string{"hop1.example.com", "hop2.example.com", "real-ca.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("resolveCNAMEChain = %v, want %v", got, want)
	}
}

func TestResolveCNAMEChainCycleGuard(t *testing.T) {
	srv := startMockDNSServer(t, map[string][]struct{ owner, target string }{
		"a.example.com": {{owner: "a.example.com", target: "b.example.com"}},
		"b.example.com": {{owner: "b.example.com", target: "a.example.com"}},
	})

	got := resolveCNAMEChainWithServers(context.Background(), "a.example.com", []string{srv}, nil, nil)
	if len(got) != 0 {
		t.Fatalf("resolveCNAMEChain on cycle = %v, want empty", got)
	}
}

func TestIsPrincipalUnknownError(t *testing.T) {
	krbErr := messages.KRBError{ErrorCode: errorcode.KDC_ERR_S_PRINCIPAL_UNKNOWN}
	if !IsPrincipalUnknownError(krbErr) {
		t.Fatal("expected IsPrincipalUnknownError to return true for KDC_ERR_S_PRINCIPAL_UNKNOWN")
	}
	otherErr := messages.KRBError{ErrorCode: errorcode.KDC_ERR_PREAUTH_FAILED}
	if IsPrincipalUnknownError(otherErr) {
		t.Fatal("expected IsPrincipalUnknownError to return false for KDC_ERR_PREAUTH_FAILED")
	}
	if IsPrincipalUnknownError(errors.New("unrelated")) {
		t.Fatal("expected IsPrincipalUnknownError to return false for generic error")
	}
}

func TestSplitAndFormatSPN(t *testing.T) {
	svc, host, port, ok := splitSPN("HOST/pki.example.com")
	if !ok || svc != "HOST" || host != "pki.example.com" || port != "" {
		t.Fatalf("splitSPN = (%q, %q, %q, %v)", svc, host, port, ok)
	}
	if got := formatSPN(svc, "ca01.example.com", port); got != "HOST/ca01.example.com" {
		t.Fatalf("formatSPN = %q", got)
	}

	svc, host, port, ok = splitSPN("HOST/pki.example.com:135")
	if !ok || svc != "HOST" || host != "pki.example.com" || port != "135" {
		t.Fatalf("splitSPN(port) = (%q, %q, %q, %v)", svc, host, port, ok)
	}
	if got := formatSPN(svc, "ca01.example.com", port); got != "HOST/ca01.example.com:135" {
		t.Fatalf("formatSPN(port) = %q", got)
	}
}

func TestInitSPNEGOAndCNAMEGuards(t *testing.T) {
	if _, _, _, err := initSPNEGOWithResolver(context.Background(), nil, "HOST/ca.example.com", spnego.KRB5TokenAPREQOptions{}, nil); err == nil {
		t.Fatal("expected error for nil kerberos client")
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if got := resolveCNAMEChainWithServers(canceled, "pki.example.com", []string{"198.51.100.1:53"}, nil, nil); len(got) != 0 {
		t.Fatalf("expected empty result on canceled context, got %v", got)
	}
}
