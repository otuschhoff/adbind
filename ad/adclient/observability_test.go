package adclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/netip"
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
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestADOptionsSingleLoggerComponentTaggingNoDuplicatesAndDNSSummaryContext(t *testing.T) {
	const secret = "s3cr3t-password-never-log"
	key, _, keyErr := crypto.GetKeyFromPassword([]byte(secret), types.NewPrincipalName(1, "alice"), "EXAMPLE.TEST", 18, nil)
	if keyErr != nil {
		t.Fatal(keyErr)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var peers sync.WaitGroup
	peers.Go(func() {
		for {
			peer, acceptErr := listener.Accept()
			if errors.Is(acceptErr, net.ErrClosed) {
				return
			}
			if acceptErr != nil {
				t.Error(acceptErr)
				return
			}
			peers.Go(func() {
				defer func() { _ = peer.Close() }()
				if deadlineErr := peer.SetDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
					t.Error(deadlineErr)
					return
				}
				request, readErr := kdc.ReadFrame(peer)
				if readErr != nil {
					t.Error(readErr)
					return
				}
				reply, replyErr := testkdc.Reply(request, key,
					types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}, time.Hour)
				if replyErr != nil {
					t.Error(replyErr)
					return
				}
				if writeErr := kdc.WriteFrame(peer, reply); writeErr != nil {
					t.Error(writeErr)
				}
			})
		}
	})
	t.Cleanup(func() {
		if closeErr := listener.Close(); closeErr != nil {
			t.Error(closeErr)
		}
		peers.Wait()
	})
	kdcAddress := netip.MustParseAddrPort(listener.Addr().String())

	dial := func(_ context.Context, _, _ string) (net.Conn, error) {
		left, right := net.Pipe()
		go func() {
			defer func() { _ = right.Close() }()
			buffer := make([]byte, 4096)
			n, readErr := right.Read(buffer)
			if readErr != nil {
				return
			}
			var request dnsmessage.Message
			if unpackErr := request.Unpack(buffer[:n]); unpackErr != nil {
				return
			}
			response := dnsmessage.Message{
				Header:    dnsmessage.Header{ID: request.ID, Response: true, RecursionAvailable: true},
				Questions: request.Questions,
			}
			for _, q := range request.Questions {
				header := dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: dnsmessage.ClassINET, TTL: 60}
				soa := dnsmessage.Resource{
					Header: dnsmessage.ResourceHeader{Name: q.Name, Type: dnsmessage.TypeSOA, Class: dnsmessage.ClassINET, TTL: 60},
					Body: &dnsmessage.SOAResource{
						NS: dnsmessage.MustNewName("dc.example.test."), MBox: dnsmessage.MustNewName("hostmaster.example.test."),
						Serial: 1, Refresh: 60, Retry: 60, Expire: 60, MinTTL: 60,
					},
				}
				if strings.HasSuffix(q.Name.String(), ".external.test.") {
					soa.Header.Name = dnsmessage.MustNewName("external.test.")
					response.RCode, response.Authorities = dnsmessage.RCodeNameError, []dnsmessage.Resource{soa}
					continue
				}
				switch q.Type { //nolint:exhaustive // Synthetic DNS fixture only answers AD discovery record types.
				case dnsmessage.TypeNS:
					response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName("dc.example.test.")}}}
				case dnsmessage.TypeSRV:
					response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.SRVResource{
						Priority: 10, Weight: 10, Port: kdcAddress.Port(), Target: dnsmessage.MustNewName("dc.example.test."),
					}}}
				case dnsmessage.TypeA:
					response.Answers = []dnsmessage.Resource{{Header: header, Body: &dnsmessage.AResource{A: [4]byte{127, 0, 0, 1}}}}
				case dnsmessage.TypeAAAA:
					response.Authorities = []dnsmessage.Resource{soa}
				case dnsmessage.TypeSOA:
					response.Authoritative, response.Answers = true, []dnsmessage.Resource{soa}
				default:
					return
				}
			}
			reply, packErr := response.Pack()
			if packErr != nil {
				return
			}
			_, _ = right.Write(reply)
		}()
		return left, nil
	}

	type ctxKey struct{}
	var mu sync.Mutex
	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var summaryCtxValues []any
	var parentExchanges []observe.ExchangeEvent
	var scEvents []observe.SecurityContextEvent

	owner, err := NewAD(ADOptions{
		DNS: addns.Options{
			Domain:             "example.test",
			RecursionProbeZone: "external.test",
			Bootstrap:          []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")},
			DNS:                dns.Options{DialContext: dial},
		},
		Credentials: kerberos.Options{
			Source: kerberos.SourcePassword, Principal: "alice", Password: secret,
		},
		Protection: "gss_seal",
		Hooks: observe.Hooks{
			Logger: logger,
			Exchange: func(_ context.Context, event observe.ExchangeEvent) {
				mu.Lock()
				defer mu.Unlock()
				parentExchanges = append(parentExchanges, event)
			},
			SecurityContext: func(_ context.Context, event observe.SecurityContextEvent) {
				mu.Lock()
				defer mu.Unlock()
				scEvents = append(scEvents, event)
			},
		},
		DNSSummaryContext: func(ctx context.Context, _ dns.SummaryEvent) {
			mu.Lock()
			defer mu.Unlock()
			summaryCtxValues = append(summaryCtxValues, ctx.Value(ctxKey{}))
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = owner.Close(ctx)
	})

	ctx := context.WithValue(t.Context(), ctxKey{}, "req-99")
	lease, err := owner.Credentials().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	sec, err := lease.NewSecurityContextWithTLS(ctx, "ldap/dc.example.test@EXAMPLE.TEST", &tls.ConnectionState{})
	if err != nil {
		t.Fatal(err)
	}
	if deleteErr := sec.DeleteSecContext(); deleteErr != nil {
		t.Fatal(deleteErr)
	}
	dnsClient, err := owner.DNS()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dnsClient.Query(ctx, "dc.example.test", dnsmessage.TypeA); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	logs := logBuf.String()
	if strings.Contains(logs, secret) {
		t.Fatalf("logs leaked password secret:\n%s", logs)
	}
	for _, wantComp := range []string{"component=dns", "component=discovery", "component=kerberos", "component=gssapi"} {
		if !strings.Contains(logs, wantComp) {
			t.Errorf("missing expected %s in logs:\n%s", wantComp, logs)
		}
	}
	// Verify every exchange event was logged exactly once (no duplicate emission).
	exchangeLogCount := strings.Count(logs, "AD SDK exchange completed")
	if exchangeLogCount != len(parentExchanges) {
		t.Fatalf("duplicate or missing exchange logs: logged=%d callbacks=%d\n%s", exchangeLogCount, len(parentExchanges), logs)
	}
	if len(scEvents) != 1 || !scEvents[0].TLSChannelBinding || scEvents[0].CacheHit {
		t.Fatalf("unexpected forwarded SecurityContextEvent: %+v", scEvents)
	}
	if len(summaryCtxValues) == 0 {
		t.Fatal("DNSSummaryContext was never invoked")
	}
	foundCorr := false
	for _, v := range summaryCtxValues {
		if v == "req-99" {
			foundCorr = true
			break
		}
	}
	if !foundCorr {
		t.Fatalf("DNSSummaryContext did not receive caller context value: %v", summaryCtxValues)
	}
}
