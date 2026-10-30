package netlogon_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/discovery/netlogon"
)

func TestNewProbeConcurrentEndpointsAreIndependent(t *testing.T) {
	wire := probeReply(t)
	probe := netlogon.NewProbe(netlogon.Options{
		LookupHost: func(context.Context, string) ([]string, error) {
			return nil, errors.New("explicit endpoint must not resolve")
		},
		DialContext: func(_ context.Context, address string, _ netip.Addr) (net.Conn, error) {
			switch address {
			case "192.0.2.1:389":
				return &replyConn{reply: wire}, nil
			case "[2001:db8::1]:389":
				return &replyConn{reply: bytes.ReplaceAll(wire, []byte("Site-A"), []byte("Site-B"))}, nil
			default:
				return nil, errors.New("probe selected another endpoint")
			}
		},
	})
	for _, profile := range []struct {
		ip, site string
	}{
		{"192.0.2.1", "Site-A"}, {"2001:db8::1", "Site-B"},
	} {
		t.Run(profile.site, func(t *testing.T) {
			t.Parallel()
			hint, err := probe(context.Background(), discovery.Endpoint{
				FQDN: "dc.example.invalid", Port: 88,
				Addresses: []netip.Addr{netip.MustParseAddr(profile.ip)},
			})
			if err != nil || hint.ClientSite != profile.site || hint.ServerSite != profile.site || hint.Domain != "example.invalid" {
				t.Fatalf("shared probe leaked endpoint state: hint=%+v err=%v", hint, err)
			}
		})
	}
}

func probeReply(t testing.TB) []byte {
	t.Helper()
	wire, err := hex.DecodeString("306b020101646604003062306004084e65746c6f676f6e31540452" +
		"17000000fd03000000112233445566778899aabbccddeeff" +
		"076578616d706c6507696e76616c696400c01803646331c018" +
		"074558414d504c450003444331000006536974652d4100c040" +
		"05000000ffffffff300c02010165070a010004000400")
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func TestNewProbeUsesEndpointAddressesAndCLDAPPort(t *testing.T) {
	for _, profile := range []struct {
		role    discovery.Role
		port    uint16
		ip      string
		address string
	}{
		{discovery.RoleKerberos, 88, "192.0.2.10", "192.0.2.10:389"},
		{discovery.RoleLDAP, 1389, "2001:db8::10", "[2001:db8::10]:389"},
	} {
		t.Run(profile.address, func(t *testing.T) {
			lookups, dials := 0, 0
			conn := &replyConn{reply: probeReply(t)}
			options := netlogon.Options{
				ClientAddress: "127.0.0.1",
				LookupHost: func(context.Context, string) ([]string, error) {
					lookups++
					return nil, errors.New("explicit endpoint must not resolve")
				},
				DialContext: func(ctx context.Context, address string, local netip.Addr) (net.Conn, error) {
					dials++
					if address != profile.address || local.String() != "127.0.0.1" {
						return nil, errors.New("wrong endpoint or source address")
					}
					if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 5*time.Second {
						return nil, errors.New("probe lost operation deadline")
					}
					return conn, nil
				},
			}
			probe := netlogon.NewProbe(options)
			options.DialContext = func(context.Context, string, netip.Addr) (net.Conn, error) {
				return nil, errors.New("options were not copied")
			}
			endpoint := discovery.Endpoint{
				FQDN: "dc.unrelated.invalid", Port: profile.port, Role: profile.role,
				Addresses: []netip.Addr{netip.MustParseAddr(profile.ip)},
			}
			hint, err := probe(context.Background(), endpoint)
			if err != nil || hint.ClientSite != "Site-A" || hint.ServerSite != "Site-A" || hint.Domain != "example.invalid" ||
				dials != 1 || lookups != 0 || conn.closes.Load() != 1 {
				t.Fatalf("wrong optional probe behavior: hint=%+v dials=%d lookups=%d err=%v", hint, dials, lookups, err)
			}
			if len(endpoint.Addresses) != 1 || endpoint.Addresses[0].String() != profile.ip || endpoint.Port != profile.port {
				t.Fatal("probe mutated endpoint")
			}
		})
	}
}

func TestNewProbePreservesResolverAndTransportErrors(t *testing.T) {
	for _, stage := range []string{"lookup", "dial", "protocol", "result"} {
		t.Run(stage, func(t *testing.T) {
			sentinel := errors.New("synthetic optional probe failure")
			lookups, dials := 0, 0
			options := netlogon.Options{
				LookupHost: func(_ context.Context, host string) ([]string, error) {
					lookups++
					if host != "dc.example.invalid" {
						t.Errorf("wrong endpoint FQDN: %s", host)
					}
					if stage == "lookup" {
						return nil, sentinel
					}
					return []string{"127.0.0.1"}, nil
				},
				DialContext: func(_ context.Context, address string, _ netip.Addr) (net.Conn, error) {
					dials++
					if address != "127.0.0.1:389" {
						t.Errorf("wrong CLDAP target: %s", address)
					}
					if stage == "dial" {
						return nil, sentinel
					}
					wire := []byte{0x30, 12, 2, 1, 1, 0x65, 7, 0x0a, 1, 0, 4, 0, 4, 0}
					if stage == "result" {
						wire[9] = 49
					}
					return &replyConn{reply: wire}, nil
				},
			}
			hint, err := netlogon.NewProbe(options)(context.Background(), discovery.Endpoint{
				FQDN: "dc.example.invalid", Port: 88, Role: discovery.RoleKerberos,
			})
			if err == nil || hint != (discovery.SiteHint{}) || lookups != 1 || dials > 1 {
				t.Fatalf("failure retried or returned hints: hint=%+v lookups=%d dials=%d err=%v", hint, lookups, dials, err)
			}
			switch stage {
			case "lookup", "dial":
				if !errors.Is(err, sentinel) {
					t.Fatalf("failure cause lost: %v", err)
				}
			case "protocol":
				if !errors.Is(err, netlogon.ErrCLDAPProtocol) {
					t.Fatalf("protocol identity lost: %v", err)
				}
			case "result":
				var result *netlogon.ResultError
				if !errors.As(err, &result) || result.ResultCode != 49 {
					t.Fatalf("result code lost: %v", err)
				}
			}
		})
	}
}

func TestNewProbeCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	probe := netlogon.NewProbe(netlogon.Options{
		LookupHost: func(context.Context, string) ([]string, error) { t.Error("canceled probe resolved"); return nil, nil },
		DialContext: func(context.Context, string, netip.Addr) (net.Conn, error) {
			t.Error("canceled probe dialed")
			return nil, nil
		},
	})
	hint, err := probe(ctx, discovery.Endpoint{FQDN: "dc.example.invalid", Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	if hint != (discovery.SiteHint{}) || !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled probe returned hint: hint=%+v err=%v", hint, err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	var dials atomic.Int32
	started := make(chan struct{})
	probe = netlogon.NewProbe(netlogon.Options{
		DialContext: func(ctx context.Context, _ string, _ netip.Addr) (net.Conn, error) {
			dials.Add(1)
			close(started)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	})
	go func() {
		select {
		case <-started:
			cancel()
		case <-ctx.Done():
		}
	}()
	start := time.Now()
	hint, err = probe(ctx, discovery.Endpoint{FQDN: "dc.example.invalid", Addresses: []netip.Addr{netip.MustParseAddr("127.0.0.1")}})
	if hint != (discovery.SiteHint{}) || !errors.Is(err, context.Canceled) || dials.Load() != 1 || time.Since(start) > 2*time.Second {
		t.Fatalf("probe lost active cancellation: hint=%+v dials=%d err=%v", hint, dials.Load(), err)
	}
}
