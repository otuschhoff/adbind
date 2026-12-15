package ldapclient

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/discovery/netlogon"
	"github.com/otuschhoff/adbind/pkg/sitequery"
	"github.com/otuschhoff/ldap/v3"
)

func cldapEXFixture(t testing.TB) []byte {
	t.Helper()
	data, err := hex.DecodeString(
		"17000000fd03000000112233445566778899aabbccddeeff" +
			"076578616d706c6507696e76616c696400c01803646331c018" +
			"074558414d504c450003444331000006536974652d4100c040" +
			"05000000ffffffff")
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestCLDAPFixtureCompressionWithIndependentDNSDecoder(t *testing.T) {
	fixture := cldapEXFixture(t)
	expected := []string{"example.invalid", "example.invalid", "dc1.example.invalid", "EXAMPLE", "DC1", "", "Site-A", "Site-A"}
	offsets := []struct {
		value   int
		pointer byte
	}{
		{24, 24},
		{41, 41},
		{43, 43},
		{49, 49},
		{58, 58},
		{63, 63},
		{64, 64},
		{72, 72},
	}
	for index, item := range offsets {
		// Only unused header/GUID bytes change, not names or their pointers.
		wire := bytes.Clone(fixture)
		clear(wire[:24])
		binary.BigEndian.PutUint16(wire[4:6], 1)
		if item.value > 255 {
			t.Fatalf("fixture compression offset %d exceeds wire byte", item.value)
		}
		copy(wire[12:], []byte{0xc0, item.pointer, 0, 1, 0, 1})
		var parser dnsmessage.Parser
		if _, err := parser.Start(wire); err != nil {
			t.Fatal(err)
		}
		question, err := parser.Question()
		if err != nil || strings.TrimSuffix(question.Name.String(), ".") != expected[index] {
			t.Fatalf("name at %d: question=%+v err=%v", item.value, question, err)
		}
	}
}

type cldapSiteSearcher struct {
	search func(*ldap.SearchRequest) (*ldap.SearchResult, error)
}

func (searcher cldapSiteSearcher) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return searcher.search(request)
}

func TestCLDAPSiteFallbackAndCancellation(t *testing.T) {
	sentinel := errors.New("synthetic discovery failure")
	for _, scenario := range []string{"cldap", "ldap", "empty-site", "both-fail", "canceled-before", "canceled-ping", "canceled-ldap", "cldap-timeout"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			pings, searches := 0, 0
			client := &ADClient{serverHost: "dc.example.invalid", ctx: ctx}
			client.siteQuery = sitequery.NewSiteQuery(cldapSiteSearcher{search: func(*ldap.SearchRequest) (*ldap.SearchResult, error) {
				searches++
				if scenario == "canceled-ldap" {
					cancel()
				}
				if scenario == "both-fail" {
					return nil, io.ErrUnexpectedEOF
				}
				return &ldap.SearchResult{Entries: []*ldap.Entry{ldap.NewEntry("", map[string][]string{"msDS-SiteName": {"LDAP-Site"}})}}, nil
			}}, "")
			if scenario == "canceled-before" {
				cancel()
			}
			method, site, err := client.getClientSiteWithFallback("", func(ctx context.Context, _, _ string) (*NetlogonResponse, error) {
				pings++
				switch scenario {
				case "cldap":
					return &NetlogonResponse{ClientSite: "CLDAP-Site"}, nil
				case "empty-site":
					return &NetlogonResponse{}, nil
				case "canceled-ping":
					cancel()
					return nil, ctx.Err()
				case "cldap-timeout":
					return nil, context.DeadlineExceeded
				default:
					return nil, sentinel
				}
			})
			switch scenario {
			case "cldap":
				if err != nil || method != "CLDAP" || site != "CLDAP-Site" || searches != 0 || pings != 1 {
					t.Fatalf("CLDAP success fell through: %s %s %v", method, site, err)
				}
			case "canceled-before", "canceled-ping", "canceled-ldap":
				if !errors.Is(err, context.Canceled) || site != "" || (scenario != "canceled-ldap" && searches != 0) {
					t.Fatalf("cancellation became fallback success: searches=%d site=%q err=%v", searches, site, err)
				}
			case "both-fail":
				if !errors.Is(err, sentinel) || !errors.Is(err, io.ErrUnexpectedEOF) || searches != 1 {
					t.Fatalf("fallback lost causes: %v", err)
				}
			default:
				if err != nil || method != "LDAP" || site != "LDAP-Site" || searches != 1 || pings != 1 {
					t.Fatalf("LDAP fallback failed: %s %s %v", method, site, err)
				}
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := &ADClient{serverHost: "dc.example.invalid", ctx: ctx}
	for _, query := range []func() error{
		func() error { _, err := CLDAPPingContext(ctx, nil, "dc.example.invalid", ""); return err },
		func() error { _, err := client.GetClientSiteViaCLDAP("", ""); return err },
		func() error { _, err := client.GetClientSiteViaCLDAPContext(ctx, "", ""); return err },
	} {
		if err := query(); !errors.Is(err, context.Canceled) {
			t.Fatalf("compatibility/context entrypoint lost cancellation: %v", err)
		}
	}
	if response, err := CLDAPPing(nil, "", ""); err == nil || response != nil {
		t.Fatal("compatibility entrypoint accepted empty target")
	}
}

type cldapFacadeConn struct {
	net.Conn
	request []byte
	fixture []byte
}

func (conn *cldapFacadeConn) SetDeadline(time.Time) error { return nil }
func (conn *cldapFacadeConn) Close() error                { return nil }
func (conn *cldapFacadeConn) Write(data []byte) (int, error) {
	conn.request = bytes.Clone(data)
	return len(data), nil
}

func (conn *cldapFacadeConn) Read(data []byte) (int, error) {
	request, err := ber.DecodePacketErr(conn.request)
	if err != nil {
		return 0, err
	}
	reader := bytes.NewReader(conn.fixture)
	var wire []byte
	for reader.Len() > 0 {
		operation, err := ber.ReadPacket(reader)
		if err != nil {
			return 0, err
		}
		message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		message.AppendChild(request.Children[0])
		message.AppendChild(operation.Children[1])
		wire = append(wire, message.Bytes()...)
	}
	return copy(data, wire), nil
}

func TestCLDAPFacadeCompatibility(t *testing.T) {
	response := &netlogon.Response{ClientSite: "Site-A"}
	if site, err := cldapClientSite(response); site != "Site-A" || err != nil {
		t.Fatalf("response alias/site mismatch: %s %v", site, err)
	}
	for _, empty := range []*NetlogonResponse{nil, {}} {
		if _, err := cldapClientSite(empty); err == nil {
			t.Fatal("empty client site accepted")
		}
	}
	if !errors.Is(ErrCLDAPProtocol, netlogon.ErrCLDAPProtocol) || !errors.Is(ErrCLDAPUnsupported, netlogon.ErrCLDAPUnsupported) {
		t.Fatal("sentinel error identities changed")
	}
	fixture := append([]byte{0x30, 0x6b, 2, 1, 1, 0x64, 0x66, 4, 0, 0x30, 0x62, 0x30, 0x60, 4, 8}, []byte("Netlogon")...)
	fixture = append(fixture, 0x31, 0x54, 4, 0x52)
	fixture = append(fixture, cldapEXFixture(t)...)
	fixture = append(fixture, 0x30, 12, 2, 1, 1, 0x65, 7, 0x0a, 1, 0, 4, 0, 4, 0)
	success := &cldapFacadeConn{fixture: fixture}
	response, err := cldapPing(context.Background(), "127.0.0.1", "", nil,
		func(context.Context, string, netip.Addr) (net.Conn, error) { return success, nil })
	if err != nil || response == nil || response.ClientSite != "Site-A" || response.ComputerName != "dc1.example.invalid" {
		t.Fatalf("root facade lost EX fields: response=%+v err=%v", response, err)
	}
	unsupported := &cldapFacadeConn{fixture: bytes.Clone(fixture)}
	unsupported.fixture[27] = 24
	if response, err := cldapPing(context.Background(), "127.0.0.1", "", nil,
		func(context.Context, string, netip.Addr) (net.Conn, error) { return unsupported, nil }); response != nil || !errors.Is(err, ErrCLDAPUnsupported) {
		t.Fatalf("root unsupported response identity lost: response=%+v err=%v", response, err)
	}
	for _, code := range []uint16{1, 49, 80, 65535} {
		message := ber.NewSequence("")
		message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, ""))
		done := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "")
		done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), ""))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
		message.AppendChild(done)
		conn := &cldapFacadeConn{fixture: message.Bytes()}
		response, err := cldapPing(context.Background(), "127.0.0.1", "", nil,
			func(context.Context, string, netip.Addr) (net.Conn, error) { return conn, nil })
		var result *ldap.Error
		if response != nil || !errors.As(err, &result) || result.ResultCode != code {
			t.Fatalf("LDAP error compatibility lost: response=%+v err=%v", response, err)
		}
	}
	conn := &cldapFacadeConn{fixture: []byte{0x30, 12, 2, 1, 1, 0x65, 7, 0x0a, 1, 0, 4, 0, 4, 0}}
	if _, err := cldapPing(context.Background(), "127.0.0.1", "", nil,
		func(context.Context, string, netip.Addr) (net.Conn, error) { return conn, nil }); !errors.Is(err, ErrCLDAPProtocol) {
		t.Fatalf("root protocol identity lost: %v", err)
	}
	for _, client := range []*ADClient{nil, {}} {
		if _, err := client.GetClientSiteViaCLDAP("", ""); err == nil {
			t.Fatal("missing client/server accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	client := &ADClient{ctx: context.Background(), serverHost: "127.0.0.1"}
	if _, err := client.GetClientSiteViaCLDAPContext(ctx, "", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("explicit context was replaced: %v", err)
	}
	client.ctx = ctx
	if _, err := client.GetClientSiteViaCLDAP("", ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("owned context was ignored: %v", err)
	}
	client.ctx = nil
	client.serverHost = "invalid:389"
	if _, err := client.GetClientSiteViaCLDAP("", ""); err == nil {
		t.Fatal("background compatibility path accepted invalid server")
	}
}
