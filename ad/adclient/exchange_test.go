package adclient

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/ad/addns"
	"github.com/otuschhoff/adbind/ad/dns"
	"github.com/otuschhoff/adbind/ad/internal/kdc"
	"github.com/otuschhoff/adbind/ad/internal/testkdc"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestADExchangeHookReachesComposedDNSAndKerberosOwners(t *testing.T) {
	testADExchangeHookReachesComposedDNSAndKerberosOwners(t, false)
}

func TestADKerberosAcquisitionWithMalformedAAAA(t *testing.T) {
	testADExchangeHookReachesComposedDNSAndKerberosOwners(t, true)
}

func listenSyntheticTCPOnlyKDC(t *testing.T) (net.Listener, net.PacketConn) {
	t.Helper()
	var held []interface{ Close() error }
	defer func() {
		for _, c := range held {
			_ = c.Close()
		}
	}()
	for range 128 {
		// Alternate UDP-first and TCP-first while holding failed sockets open
		// briefly so Windows's ephemeral allocator advances past any 100-port
		// Hyper-V/WinNAT TCP or UDP exclusion block.
		if udpConn, err := net.ListenPacket("udp", "127.0.0.1:0"); err == nil {
			if listener, tcpErr := net.Listen("tcp", udpConn.LocalAddr().String()); tcpErr == nil {
				return listener, udpConn
			}
			held = append(held, udpConn)
		}
		if listener, err := net.Listen("tcp", "127.0.0.1:0"); err == nil {
			if udpConn, udpErr := net.ListenPacket("udp", listener.Addr().String()); udpErr == nil {
				return listener, udpConn
			}
			held = append(held, listener)
		}
	}
	t.Fatal("unable to reserve matching TCP and UDP ports for synthetic KDC")
	return nil, nil
}

func testADExchangeHookReachesComposedDNSAndKerberosOwners(t *testing.T, malformedAAAA bool) {
	t.Helper()
	const secret = "synthetic password"
	key, _, keyErr := crypto.GetKeyFromPassword([]byte(secret), types.NewPrincipalName(1, "alice"), "EXAMPLE.TEST", 18, nil)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	listener, udpConn := listenSyntheticTCPOnlyKDC(t)
	tooBigErr := messages.NewKRBError(
		types.NewPrincipalName(2, "krbtgt/EXAMPLE.TEST"),
		"EXAMPLE.TEST",
		errorcode.KRB_ERR_RESPONSE_TOO_BIG,
		"use TCP",
	)
	tooBigReply, marshalErr := tooBigErr.Marshal()
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	var peers sync.WaitGroup
	peers.Go(func() {
		buf := make([]byte, 4096)
		for {
			_, addr, err := udpConn.ReadFrom(buf)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				return
			}
			_, _ = udpConn.WriteTo(tooBigReply, addr)
		}
	})
	peers.Go(func() {
		for {
			peer, err := listener.Accept()
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				t.Error(err)
				return
			}
			peers.Go(func() {
				defer func() { _ = peer.Close() }()
				if err := peer.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Error(err)
					return
				}
				request, err := kdc.ReadFrame(peer)
				if err != nil {
					t.Error(err)
					return
				}
				reply, err := testkdc.Reply(request, key,
					types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}, time.Hour)
				if err != nil {
					t.Error(err)
					return
				}
				if err := kdc.WriteFrame(peer, reply); err != nil {
					t.Error(err)
				}
			})
		}
	})
	t.Cleanup(func() {
		if err := udpConn.Close(); err != nil {
			t.Error(err)
		}
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
		peers.Wait()
	})
	kdcAddress, addressErr := netip.ParseAddrPort(listener.Addr().String())
	if addressErr != nil {
		t.Fatal(addressErr)
	}
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		if _, err := netip.ParseAddrPort(address); err != nil || network != "udp" {
			return nil, errors.New("synthetic DNS requires numeric UDP endpoints")
		}
		left, right := net.Pipe()
		peers.Go(func() {
			defer func() { _ = right.Close() }()
			body := make([]byte, 4096)
			count, err := right.Read(body)
			if err != nil {
				t.Error(err)
				return
			}
			var request dnsmessage.Message
			if unpackErr := request.Unpack(body[:count]); unpackErr != nil {
				t.Error(unpackErr)
				return
			}
			question := request.Questions[0]
			response := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true},
				Questions: request.Questions,
			}
			header := dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 3600}
			soa := dnsmessage.Resource{
				Header: dnsmessage.ResourceHeader{
					Name:  dnsmessage.MustNewName("example.test."),
					Class: dnsmessage.ClassINET, TTL: 3600,
				},
				Body: &dnsmessage.SOAResource{
					NS:   dnsmessage.MustNewName("dc.example.test."),
					MBox: dnsmessage.MustNewName("hostmaster.example.test."), MinTTL: 3600,
				},
			}
			if strings.HasSuffix(question.Name.String(), ".external.test.") {
				soa.Header.Name = dnsmessage.MustNewName("external.test.")
				response.RCode, response.Authorities = dnsmessage.RCodeNameError, []dnsmessage.Resource{soa}
			} else {
				switch question.Type { //nolint:exhaustive // Any DNS type outside the fixture's acquisition contract must fail the test.
				case dnsmessage.TypeNS:
					response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName("dc.example.test.")}}}
				case dnsmessage.TypeSRV:
					port := uint16(389)
					if strings.HasPrefix(question.Name.String(), "_kerberos.") {
						port = kdcAddress.Port()
					}
					response.Answers = []dnsmessage.Resource{{
						Header: header,
						Body:   &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("dc.example.test."), Port: port},
					}}
				case dnsmessage.TypeA:
					response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
				case dnsmessage.TypeAAAA:
					if !malformedAAAA {
						response.Authorities = []dnsmessage.Resource{soa}
					}
				case dnsmessage.TypeSOA:
					response.Authoritative, response.Answers = true, []dnsmessage.Resource{soa}
				default:
					t.Error("unexpected DNS request", question.Type)
					return
				}
			}
			reply, err := response.Pack()
			if err != nil {
				t.Error(err)
				return
			}
			if _, err := right.Write(reply); err != nil {
				t.Error(err)
			}
		})
		return left, nil
	}
	var mu sync.Mutex
	var events []observe.ExchangeEvent
	dnsEvents, kerberosEvents := 0, 0
	aaaaFailures := 0
	owner, err := NewAD(ADOptions{
		DNS: addns.Options{
			Domain: "example.test", RecursionProbeZone: "external.test",
			Bootstrap: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")},
			DNS: dns.Options{DialContext: dial, Observe: func(event dns.Event) {
				if event.Kind == dnsmessage.TypeAAAA && errors.Is(event.Err, dns.ErrMalformed) {
					mu.Lock()
					defer mu.Unlock()
					aaaaFailures++
				}
			}, Hooks: observe.Hooks{Exchange: func(context.Context, observe.ExchangeEvent) {
				mu.Lock()
				defer mu.Unlock()
				dnsEvents++
			}}},
		},
		Credentials: kerberos.Options{
			Source: kerberos.SourcePassword, Principal: "alice", Password: secret,
			Hooks: observe.Hooks{Exchange: func(context.Context, observe.ExchangeEvent) {
				mu.Lock()
				defer mu.Unlock()
				kerberosEvents++
			}},
		},
		Protection: "gss_seal",
		Hooks: observe.Hooks{Exchange: func(_ context.Context, event observe.ExchangeEvent) {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, event)
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if closeErr := owner.Close(ctx); closeErr != nil {
			t.Error(closeErr)
		}
	})
	lease, err := owner.Credentials().Acquire(t.Context())
	if err != nil {
		mu.Lock()
		defer mu.Unlock()
		t.Fatal("composed credential acquisition", err, events)
	}
	lease.Release()
	mu.Lock()
	defer mu.Unlock()
	dnsCount, kerberosCount := 0, 0
	for _, event := range events {
		switch event.Protocol {
		case "dns":
			dnsCount++
		case "kerberos":
			kerberosCount++
			if event.Server != net.JoinHostPort("dc.example.test", strconv.Itoa(int(kdcAddress.Port()))) || event.Address != listener.Addr().String() ||
				event.Request != "AS-REQ" || event.Transport != "tcp" {
				t.Fatal("composed KDC endpoint attribution lost", event)
			}
		}
	}
	if dnsCount == 0 || kerberosCount != 1 || dnsCount != dnsEvents || kerberosCount != kerberosEvents {
		t.Fatal("combined hooks replaced leaf hooks or missed composed exchanges", events, dnsEvents, kerberosEvents)
	}
	if malformedAAAA && aaaaFailures == 0 {
		t.Fatal("successful Kerberos acquisition erased malformed AAAA diagnostics")
	}
}
