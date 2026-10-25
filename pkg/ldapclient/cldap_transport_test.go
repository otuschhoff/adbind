package ldapclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/sitequery"
)

func cldapTestReply(request, fixture []byte) (entry, done []byte, err error) {
	packet, err := ber.DecodePacketErr(request)
	if err != nil {
		return nil, nil, err
	}
	if len(packet.Children) != 2 {
		return nil, nil, errors.New("invalid request shape")
	}
	id, ok := packet.Children[0].Value.(int64)
	if !ok || id <= 0 || id > 0x7fffffff {
		return nil, nil, errors.New("invalid request message ID")
	}
	parts := make([][]byte, 0, 2)
	for _, raw := range [][]byte{fixture[:109], fixture[109:]} {
		original, err := ber.DecodePacketErr(raw)
		if err != nil {
			return nil, nil, err
		}
		message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
		message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, ""))
		message.AppendChild(original.Children[1])
		parts = append(parts, message.Bytes())
	}
	return parts[0], parts[1], nil
}

func TestCLDAPPrivateUDPExchange(t *testing.T) {
	for _, profile := range []struct {
		split   bool
		address string
	}{
		{false, "127.0.0.1"}, {true, "127.0.0.1"},
		{false, "::ffff:127.0.0.1"}, {true, "::ffff:127.0.0.1"},
	} {
		t.Run(fmt.Sprintf("split=%v/address=%s", profile.split, profile.address), func(t *testing.T) {
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			fixture := cldapLDAPFixture(t)
			go func() {
				buffer := make([]byte, maxCLDAPDatagram)
				n, address, err := peer.ReadFromUDP(buffer)
				if err != nil {
					done <- err
					return
				}
				entry, completion, err := cldapTestReply(buffer[:n], fixture)
				if err != nil {
					done <- err
					return
				}
				replies := [][]byte{append(entry, completion...)}
				if profile.split {
					replies = [][]byte{entry, completion}
				}
				for _, response := range replies {
					if _, err := peer.WriteToUDP(response, address); err != nil {
						done <- err
						return
					}
				}
				done <- nil
			}()
			lookups, dials := 0, 0
			response, err := cldapPing(context.Background(), "dc.example.invalid", profile.address,
				func(ctx context.Context, name string) ([]string, error) {
					lookups++
					if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > cldapTimeout || name != "dc.example.invalid" {
						return nil, errors.New("lookup lacks expected context/name")
					}
					return []string{profile.address}, nil
				},
				func(ctx context.Context, address string, local netip.Addr) (net.Conn, error) {
					dials++
					if address != "127.0.0.1:389" || local.String() != "127.0.0.1" {
						return nil, errors.New("wrong selected peer/source")
					}
					return dialCLDAP(ctx, peer.LocalAddr().String(), local)
				})
			if err != nil || response.ClientSite != "Site-A" || lookups != 1 || dials != 1 {
				t.Fatalf("private exchange: response=%+v lookups=%d dials=%d err=%v", response, lookups, dials, err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestCLDAPCancellationAcrossResolutionDialAndReceive(t *testing.T) {
	for _, stage := range []string{"lookup", "dial", "write", "receive"} {
		for _, expired := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/timeout=%v", stage, expired), func(t *testing.T) {
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				if expired {
					var stop context.CancelFunc
					ctx, stop = context.WithTimeout(ctx, 40*time.Millisecond)
					defer stop()
				}
				started := make(chan struct{})
				go func() {
					select {
					case <-started:
						if !expired {
							cancel()
						}
					case <-ctx.Done():
					}
				}()
				var remote net.Conn
				defer func() {
					if remote != nil {
						remote.Close()
					}
				}()
				lookup := func(ctx context.Context, _ string) ([]string, error) {
					if stage == "lookup" {
						close(started)
						<-ctx.Done()
						return nil, ctx.Err()
					}
					return []string{"127.0.0.1"}, nil
				}
				dial := func(ctx context.Context, _ string, _ netip.Addr) (net.Conn, error) {
					if stage == "dial" {
						close(started)
						<-ctx.Done()
						return nil, ctx.Err()
					}
					client, server := net.Pipe()
					remote = server
					if stage == "write" {
						close(started)
						return client, nil
					}
					go func() {
						buffer := make([]byte, maxCLDAPDatagram)
						_, _ = server.Read(buffer)
						close(started)
					}()
					return client, nil
				}
				start := time.Now()
				response, err := cldapPing(ctx, "dc.example.invalid", "", lookup, dial)
				expected := context.Canceled
				if expired {
					expected = context.DeadlineExceeded
				}
				if response != nil || !errors.Is(err, expected) || time.Since(start) > 2*time.Second {
					t.Fatalf("unbounded or lost cancellation: response=%+v elapsed=%s err=%v", response, time.Since(start), err)
				}
			})
		}
	}
}

func TestCLDAPInvalidTargetsNeverDial(t *testing.T) {
	for _, inputs := range [][2]string{
		{"", ""}, {":389", ""}, {"dc.example.invalid:389", ""}, {" bad.example", ""},
		{"0.0.0.0", ""}, {"::", ""}, {"224.0.0.1", ""}, {"bad\x00host", ""},
		{"dc.example.invalid", "hostname"}, {"dc.example.invalid", "0.0.0.0"},
		{"dc.example.invalid", "ff02::1"},
		{"::ffff:0.0.0.0", ""}, {"255.255.255.255", ""}, {"::ffff:255.255.255.255", ""},
		{"dc.example.invalid", "::ffff:0.0.0.0"}, {"dc.example.invalid", "255.255.255.255"},
	} {
		calls := 0
		response, err := cldapPing(context.Background(), inputs[0], inputs[1],
			func(context.Context, string) ([]string, error) { calls++; return nil, errors.New("must not resolve") },
			func(context.Context, string, netip.Addr) (net.Conn, error) {
				calls++
				return nil, errors.New("must not dial")
			})
		if err == nil || response != nil || calls != 0 {
			t.Fatalf("invalid target %q/%q contacted network: %d %v", inputs[0], inputs[1], calls, err)
		}
	}
	for _, addresses := range [][]string{nil, {"invalid"}, {"0.0.0.0"}, {"ff02::1"}, {"::ffff:0.0.0.0"}, {"255.255.255.255"}} {
		dials := 0
		response, err := cldapPing(context.Background(), "dc.example.invalid", "",
			func(context.Context, string) ([]string, error) { return addresses, nil },
			func(context.Context, string, netip.Addr) (net.Conn, error) {
				dials++
				return nil, errors.New("must not dial")
			})
		if err == nil || response != nil || dials != 0 {
			t.Fatalf("invalid resolution %v dialed: %v", addresses, err)
		}
	}
}

func TestCLDAPValidUnicastScopes(t *testing.T) {
	for _, literal := range []string{
		"127.0.0.1", "192.0.2.1", "198.51.100.1", "169.254.1.2",
		"::1", "2001:db8::1", "fd00::1", "fe80::1%eth0", "::ffff:127.0.0.1",
	} {
		address, err := netip.ParseAddr(literal)
		if err != nil || !validCLDAPIP(address.Unmap()) {
			t.Errorf("valid unicast scope rejected: %s %v", literal, err)
		}
	}
}

type cldapFaultConn struct {
	net.Conn
	deadlineErr error
	write       func([]byte) (int, error)
	read        func([]byte) (int, error)
	closed      atomic.Int32
}

func (conn *cldapFaultConn) SetDeadline(time.Time) error    { return conn.deadlineErr }
func (conn *cldapFaultConn) Write(data []byte) (int, error) { return conn.write(data) }
func (conn *cldapFaultConn) Read(data []byte) (int, error)  { return conn.read(data) }
func (conn *cldapFaultConn) Close() error                   { conn.closed.Add(1); return nil }

func TestCLDAPTransportFailuresNeverRetry(t *testing.T) {
	sentinel := errors.New("synthetic CLDAP transport failure")
	for _, stage := range []string{"deadline", "write", "short-write", "zero-write", "read", "oversized"} {
		t.Run(stage, func(t *testing.T) {
			writes, dials := 0, 0
			conn := &cldapFaultConn{}
			if stage == "deadline" {
				conn.deadlineErr = sentinel
			}
			conn.write = func(raw []byte) (int, error) {
				writes++
				switch stage {
				case "write":
					return 3, sentinel
				case "short-write":
					return len(raw) - 1, nil
				case "zero-write":
					return 0, nil
				default:
					return len(raw), nil
				}
			}
			conn.read = func(raw []byte) (int, error) {
				if stage == "oversized" {
					return copy(raw, make([]byte, maxCLDAPDatagram+1)), nil
				}
				return 0, sentinel
			}
			response, err := cldapPing(context.Background(), "::1", "",
				func(context.Context, string) ([]string, error) { t.Fatal("literal IP resolved"); return nil, nil },
				func(_ context.Context, address string, _ netip.Addr) (net.Conn, error) {
					dials++
					if address != "[::1]:389" {
						t.Errorf("IPv6 target not bracketed: %q", address)
					}
					return conn, nil
				})
			if response != nil || err == nil || dials != 1 || writes > 1 || conn.closed.Load() != 1 {
				t.Fatalf("failure retried or succeeded: response=%+v writes=%d dials=%d closes=%d err=%v", response, writes, dials, conn.closed.Load(), err)
			}
			if stage == "short-write" || stage == "zero-write" {
				if !errors.Is(err, io.ErrShortWrite) {
					t.Fatalf("lost short datagram write: %v", err)
				}
			} else if stage != "oversized" && !errors.Is(err, sentinel) {
				t.Fatalf("lost transport failure cause: %v", err)
			}
		})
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
		func() error { _, err := CLDAPPingContext(ctx, "dc.example.invalid", ""); return err },
		func() error { _, err := client.GetClientSiteViaCLDAP("", ""); return err },
		func() error { _, err := client.GetClientSiteViaCLDAPContext(ctx, "", ""); return err },
	} {
		if err := query(); !errors.Is(err, context.Canceled) {
			t.Fatalf("compatibility/context entrypoint lost cancellation: %v", err)
		}
	}
	if response, err := CLDAPPing("", ""); err == nil || response != nil {
		t.Fatal("compatibility entrypoint accepted empty target")
	}
}

func TestCLDAPRequiresSearchCompletion(t *testing.T) {
	var request []byte
	fixture := cldapLDAPFixture(t)
	reads := 0
	conn := &cldapFaultConn{
		write: func(raw []byte) (int, error) { request = bytes.Clone(raw); return len(raw), nil },
		read: func(raw []byte) (int, error) {
			reads++
			if reads > 1 {
				return 0, io.EOF
			}
			entry, _, err := cldapTestReply(request, fixture)
			if err != nil {
				return 0, err
			}
			return copy(raw, entry), nil
		},
	}
	response, err := cldapPing(context.Background(), "127.0.0.1", "", nil,
		func(context.Context, string, netip.Addr) (net.Conn, error) { return conn, nil })
	if response != nil || !errors.Is(err, io.EOF) || reads != 2 {
		t.Fatalf("partial search became success: response=%+v reads=%d err=%v", response, reads, err)
	}
}

func TestCLDAPPrivateUDPMalformedAndOversizedDatagrams(t *testing.T) {
	for _, scenario := range []string{"oversized", "truncated", "search-error", "wrong-id"} {
		t.Run(scenario, func(t *testing.T) {
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err := peer.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
				t.Fatal(err)
			}
			fixture := cldapLDAPFixture(t)
			done := make(chan error, 1)
			go func() {
				buffer := make([]byte, maxCLDAPDatagram)
				n, address, err := peer.ReadFromUDP(buffer)
				if err != nil {
					done <- err
					return
				}
				entry, completion, err := cldapTestReply(buffer[:n], fixture)
				if err != nil {
					done <- err
					return
				}
				var response []byte
				switch scenario {
				case "oversized":
					response = make([]byte, maxCLDAPDatagram+500)
				case "truncated":
					response = append(entry, completion[:len(completion)-1]...)
				case "search-error":
					completion[len(completion)-5] = 49
					response = completion
				case "wrong-id":
					response = fixture
					request, err := ber.DecodePacketErr(buffer[:n])
					if err != nil {
						done <- err
						return
					}
					if request.Children[0].Value == int64(1) {
						response = bytes.Clone(fixture)
						response[4] = 2
					}
				}
				_, err = peer.WriteToUDP(response, address)
				done <- err
			}()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			response, err := cldapPing(ctx, "127.0.0.1", "", nil,
				func(ctx context.Context, _ string, _ netip.Addr) (net.Conn, error) {
					return dialCLDAP(ctx, peer.LocalAddr().String(), netip.Addr{})
				})
			if response != nil || err == nil {
				t.Fatalf("bad private datagram became success: %+v %v", response, err)
			}
			if scenario == "search-error" {
				var searchErr *ldap.Error
				if !errors.As(err, &searchErr) || searchErr.ResultCode != 49 {
					t.Fatalf("LDAP failure cause lost: %v", err)
				}
			} else if !errors.Is(err, ErrCLDAPProtocol) {
				t.Fatalf("bad datagram did not return protocol error: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}
