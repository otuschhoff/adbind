package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/jcmturner/gofork/encoding/asn1"

	"github.com/otuschhoff/adbind/ad/compat/kdc"
	"github.com/otuschhoff/adbind/ad/compat/testkdc"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v8/iana/patype"
	"github.com/otuschhoff/gokrb5/v8/keytab"
	"github.com/otuschhoff/gokrb5/v8/messages"
	"github.com/otuschhoff/gokrb5/v8/types"
)

const (
	fixtureRealm = "HOME.TEST"
	fixtureUser  = "MACHINE$"
)

func diagnosticKDCFixture(t *testing.T, address string, preference int) (*krbconfig.Config, *keytab.Keytab, types.EncryptionKey) {
	t.Helper()
	cfg := krbconfig.New()
	cfg.LibDefaults.DefaultRealm = fixtureRealm
	cfg.LibDefaults.DNSLookupKDC = false
	cfg.LibDefaults.UDPPreferenceLimit = preference
	cfg.Realms = []krbconfig.Realm{{Realm: fixtureRealm, KDC: []string{address}}}
	kt := keytab.New()
	if err := kt.AddEntry(fixtureUser, fixtureRealm, "local-test-fixture", time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	key, _, err := kt.GetEncryptionKey(types.NewPrincipalName(1, fixtureUser), fixtureRealm, 1, 18)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, kt, key
}

func listenDiagnosticKDC(t *testing.T) (*net.TCPListener, *net.UDPConn) {
	t.Helper()
	tcp, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := tcp.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	address, ok := tcp.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("expected TCP listener address")
	}
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: address.IP, Port: address.Port})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := udp.Close(); err != nil {
			t.Error(err)
		}
	})
	return tcp, udp
}

func acceptDiagnosticFrame(listener *net.TCPListener) (net.Conn, []byte, error) {
	if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, nil, err
	}
	conn, err := listener.AcceptTCP()
	if err != nil {
		return nil, nil, err
	}
	if deadlineErr := conn.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
		return nil, nil, errors.Join(deadlineErr, conn.Close())
	}
	payload, err := kdc.ReadFrame(conn)
	if err != nil {
		return nil, nil, errors.Join(err, conn.Close())
	}
	return conn, payload, nil
}

func readDiagnosticDatagram(udp *net.UDPConn) ([]byte, *net.UDPAddr, error) {
	if err := udp.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return nil, nil, fmt.Errorf("set fixture UDP deadline: %w", err)
	}
	buffer := make([]byte, 4096)
	n, addr, err := udp.ReadFromUDP(buffer)
	if err != nil {
		return nil, nil, fmt.Errorf("read fixture UDP datagram: %w", err)
	}
	return buffer[:n], addr, nil
}

func requireNoDiagnosticRequests(t *testing.T, tcp *net.TCPListener, udp *net.UDPConn) {
	t.Helper()
	if err := tcp.SetDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if conn, err := tcp.AcceptTCP(); err == nil {
		t.Fatal("unexpected TCP request", conn.Close())
	} else if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(err)
	}
	var b [1]byte
	if err := udp.SetReadDeadline(time.Now().Add(15 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := udp.ReadFromUDP(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected UDP read result: %v", err)
	}
}

func readDiagnosticLoginRequest(t *testing.T, tcp *net.TCPListener, udp *net.UDPConn, preference int) (net.Conn, []byte) {
	t.Helper()
	if preference > 2 {
		request, _, err := readDiagnosticDatagram(udp)
		if err != nil {
			t.Fatal(err)
		}
		return nil, request
	}
	conn, request, err := acceptDiagnosticFrame(tcp)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := conn.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	return conn, request
}

func testDiagnosticKRBError(t *testing.T, code int32) []byte {
	t.Helper()
	reply := messages.NewKRBError(types.NewPrincipalName(2, "krbtgt/"+fixtureRealm), fixtureRealm, code, "")
	if code == errorcode.KDC_ERR_PREAUTH_REQUIRED {
		hint, err := asn1.Marshal(types.ETypeInfo2{{EType: 18}})
		if err != nil {
			t.Fatal(err)
		}
		reply.EData, err = asn1.Marshal(types.PADataSequence{{PADataType: patype.PA_ETYPE_INFO2, PADataValue: hint}})
		if err != nil {
			t.Fatal(err)
		}
	}
	encoded, err := reply.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestDiagnosticLoginCancelsKDCRead(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name       string
		preference int
		native     bool
	}{
		{name: "native control", preference: 1, native: true},
		{name: "tcp without udp fallback after cancellation", preference: 2},
		{name: "udp", preference: 4096},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tcp, udp := listenDiagnosticKDC(t)
			cfg, kt, _ := diagnosticKDCFixture(t, tcp.Addr().String(), tt.preference)
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			cause := errors.New("fixture canceled login")
			result := make(chan error, 1)
			if tt.native {
				cl := client.NewWithKeytab(fixtureUser, fixtureRealm, kt, cfg, client.DisablePAReqEncPARep(true))
				defer cl.Destroy()
				go func() { result <- diagnosticLogin(ctx, cl.Login) }()
			} else {
				cl, err := newDiagnosticKerberos(fixtureUser, fixtureRealm, kt, cfg, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer cl.Destroy()
				go func() { result <- cl.login(ctx) }()
			}
			conn, request := readDiagnosticLoginRequest(t, tcp, udp, tt.preference)
			var asReq messages.ASReq
			if err := asReq.Unmarshal(request); err != nil {
				t.Fatalf("expected AS-REQ before cancellation: %v", err)
			}
			cancel(cause)
			if tt.native {
				// The baseline stage guard cannot interrupt a blocked native read.
				select {
				case err := <-result:
					t.Fatalf("native call unexpectedly stopped: %v", err)
				case <-time.After(100 * time.Millisecond):
				}
				if err := kdc.WriteFrame(conn, testDiagnosticKRBError(t, errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN)); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case err := <-result:
				if !errors.Is(err, cause) || !errors.Is(err, context.Canceled) {
					t.Fatalf("missing cancellation causes: %v", err)
				}
				if !tt.native && !errors.Is(err, net.ErrClosed) {
					t.Fatalf("missing socket abort cause: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("login did not return promptly")
			}
			if conn != nil {
				var b [1]byte
				if _, err := conn.Read(b[:]); !errors.Is(err, io.EOF) {
					t.Fatalf("expected physical socket closure, got %v", err)
				}
			}
			requireNoDiagnosticRequests(t, tcp, udp)
		})
	}
}

func TestDiagnosticKDCAuthenticatedTicketExchange(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"success", "cancel tgs"} {
		t.Run(name, func(t *testing.T) {
			tcp, udp := listenDiagnosticKDC(t)
			cfg, kt, fixtureKey := diagnosticKDCFixture(t, tcp.Addr().String(), 1)
			cl, err := newDiagnosticKerberos(fixtureUser, fixtureRealm, kt, cfg, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(cl.Destroy)
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			cause := errors.New("fixture canceled tgs")
			tgs := make(chan struct{})
			peer := make(chan error, 1)
			challenge := testDiagnosticKRBError(t, errorcode.KDC_ERR_PREAUTH_REQUIRED)
			go func() {
				peer <- serveDiagnosticTickets(tcp, fixtureKey, challenge, name == "cancel tgs", tgs)
			}()
			if err := cl.login(ctx); err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				ticket, key, err := cl.serviceTicket(ctx, "ldap/dc.home.test")
				if err == nil && (ticket.Realm != fixtureRealm || len(key.KeyValue) == 0) {
					err = errors.New("missing verified service ticket or session key")
				}
				result <- err
			}()
			select {
			case <-tgs:
			case err := <-peer:
				t.Fatalf("did not get authenticated TGS request: %v", err)
			case <-time.After(3 * time.Second):
				t.Fatal("TGS request did not reach fixture")
			}
			if name == "cancel tgs" {
				cancel(cause)
			}
			select {
			case err := <-result:
				if name == "success" && err != nil {
					t.Fatal(err)
				}
				if name == "cancel tgs" && (!errors.Is(err, cause) || !errors.Is(err, net.ErrClosed)) {
					t.Fatalf("missing TGS cancellation and socket causes: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("service ticket call did not return promptly")
			}
			if err := <-peer; err != nil {
				t.Fatal(err)
			}
			if name == "success" {
				if _, _, err := cl.serviceTicket(ctx, "ldap/dc.home.test"); err != nil {
					t.Fatalf("retrieve cached service ticket: %v", err)
				}
			}
			requireNoDiagnosticRequests(t, tcp, udp)
		})
	}
}

func TestDiagnosticLoginPreservesKDCRejection(t *testing.T) {
	t.Parallel()
	tcp, udp := listenDiagnosticKDC(t)
	cfg, kt, _ := diagnosticKDCFixture(t, tcp.Addr().String(), 2)
	cl, err := newDiagnosticKerberos(fixtureUser, fixtureRealm, kt, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Destroy)
	const code = errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN
	rejection := testDiagnosticKRBError(t, code)
	result := make(chan error, 1)
	go func() { result <- cl.login(t.Context()) }()
	conn, _ := readDiagnosticLoginRequest(t, tcp, udp, 2)
	if err := kdc.WriteFrame(conn, rejection); err != nil {
		t.Fatal(err)
	}
	select {
	case loginErr := <-result:
		krbErr, ok := errors.AsType[messages.KRBError](loginErr)
		if !ok || krbErr.ErrorCode != code {
			t.Fatalf("expected typed KDC rejection: %v", loginErr)
		}
	case <-time.After(time.Second):
		t.Fatal("login did not return after rejection")
	}
	requireNoDiagnosticRequests(t, tcp, udp)
}

func serveDiagnosticTickets(
	tcp *net.TCPListener,
	key types.EncryptionKey,
	challenge []byte,
	stallTGS bool,
	tgs chan<- struct{},
) error {
	for step, tag := range []byte{0x6a, 0x6a, 0x6c} {
		err := func() (resultErr error) {
			conn, request, err := acceptDiagnosticFrame(tcp)
			if err != nil {
				return err
			}
			defer func() { resultErr = errors.Join(resultErr, conn.Close()) }()
			if len(request) == 0 || request[0] != tag {
				return fmt.Errorf("expected Kerberos request tag %#x", tag)
			}
			if step == 0 {
				return kdc.WriteFrame(conn, challenge)
			}
			if step == 1 {
				if verifyErr := verifyDiagnosticPreauth(request); verifyErr != nil {
					return verifyErr
				}
			}
			reply, err := testkdc.Reply(request, key, key, time.Hour)
			if err != nil {
				return err
			}
			if tag == 0x6c {
				close(tgs)
				if stallTGS {
					var b [1]byte
					if _, err := conn.Read(b[:]); !errors.Is(err, io.EOF) {
						return fmt.Errorf("expected EOF after cancel: %w", err)
					}
					return nil
				}
			}
			return kdc.WriteFrame(conn, reply)
		}()
		if err != nil {
			return err
		}
	}
	return nil
}

func verifyDiagnosticPreauth(payload []byte) error {
	var asReq messages.ASReq
	if err := asReq.Unmarshal(payload); err != nil {
		return fmt.Errorf("decode fixture preauthenticated AS request: %w", err)
	}
	if !slices.ContainsFunc(asReq.PAData, func(pa types.PAData) bool { return pa.PADataType == patype.PA_ENC_TIMESTAMP }) {
		return errors.New("AS request did not answer the preauthentication challenge")
	}
	return nil
}

func TestDiagnosticKDCUDPThresholdAndKRBErrorFallback(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		code int32
	}{
		{name: "udp too big switches to tcp", code: errorcode.KRB_ERR_RESPONSE_TOO_BIG},
		{name: "udp rejection stops", code: errorcode.KDC_ERR_C_PRINCIPAL_UNKNOWN},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tcp, udp := listenDiagnosticKDC(t)
			payload := []byte{1, 2}
			udpReply := testDiagnosticKRBError(t, tt.code)
			tcpReply := testDiagnosticKRBError(t, errorcode.KDC_ERR_PREAUTH_FAILED)
			result := make(chan error, 1)
			go func() {
				reply, err := exchangeDiagnosticKDC(t.Context(), tcp.Addr().String(), payload, len(payload))
				expectedReply, expectedCode := udpReply, tt.code
				if tt.code == errorcode.KRB_ERR_RESPONSE_TOO_BIG {
					expectedReply, expectedCode = tcpReply, errorcode.KDC_ERR_PREAUTH_FAILED
				}
				krbErr, ok := errors.AsType[messages.KRBError](err)
				if !bytes.Equal(reply, expectedReply) || !ok || krbErr.ErrorCode != expectedCode {
					result <- fmt.Errorf("incorrect reply or typed rejection: %w", err)
					return
				}
				result <- nil
			}()
			got, addr, err := readDiagnosticDatagram(udp)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("expected UDP request at inclusive threshold: %v", err)
			}
			if _, err := udp.WriteToUDP(udpReply, addr); err != nil {
				t.Fatal(err)
			}
			if tt.code == errorcode.KRB_ERR_RESPONSE_TOO_BIG {
				conn, got, err := acceptDiagnosticFrame(tcp)
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, payload) {
					t.Error("fallback changed request")
				}
				if err := errors.Join(kdc.WriteFrame(conn, tcpReply), conn.Close()); err != nil {
					t.Fatal(err)
				}
			}
			if err := <-result; err != nil {
				t.Fatal(err)
			}
			requireNoDiagnosticRequests(t, tcp, udp)
		})
	}
}

func TestDiagnosticKDCTCPTransportFailureFallsBack(t *testing.T) {
	t.Parallel()
	tcp, udp := listenDiagnosticKDC(t)
	payload := []byte{1, 2, 3}
	reply := []byte{4, 5}
	result := make(chan error, 1)
	go func() {
		got, err := exchangeDiagnosticKDC(t.Context(), tcp.Addr().String(), payload, len(payload)-1)
		if err == nil && !bytes.Equal(got, reply) {
			err = errors.New("fallback did not return UDP reply")
		}
		result <- err
	}()
	conn, got, err := acceptDiagnosticFrame(tcp)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Error("TCP request did not match")
	}
	if closeErr := conn.Close(); closeErr != nil {
		t.Fatal(closeErr)
	}
	got, addr, err := readDiagnosticDatagram(udp)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("expected UDP fallback with unchanged request: %v", err)
	}
	if _, err := udp.WriteToUDP(reply, addr); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	requireNoDiagnosticRequests(t, tcp, udp)
}

func TestDiagnosticKDCEnvelopeRoutesByExchangeRealm(t *testing.T) {
	t.Parallel()
	home, homeUDP := listenDiagnosticKDC(t)
	target, targetUDP := listenDiagnosticKDC(t)
	cfg, kt, _ := diagnosticKDCFixture(t, home.Addr().String(), 1)
	cfg.Realms = append(cfg.Realms, krbconfig.Realm{Realm: "TARGET.TEST", KDC: []string{target.Addr().String()}})
	cl, err := newDiagnosticKerberos(fixtureUser, fixtureRealm, kt, cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(cl.Destroy)
	// A cross-realm request may name a different service realm in its body.
	// The relay must use only the client-supplied exchange realm.
	payload := []byte(fixtureRealm)
	result := make(chan error, 1)
	go func() {
		result <- runDiagnosticEnvelope(t.Context(), cl.transport, payload, "target.test")
	}()
	conn, got, err := acceptDiagnosticFrame(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Error("relay altered inner request")
	}
	if err := errors.Join(kdc.WriteFrame(conn, []byte{1}), conn.Close()); err != nil {
		t.Fatal(err)
	}
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if err := runDiagnosticEnvelope(t.Context(), cl.transport, payload, "uncatalogued.invalid"); err == nil {
		t.Fatal("relay accepted an undiscovered realm")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := cl.login(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled Login: %v", err)
	}
	requireNoDiagnosticRequests(t, home, homeUDP)
	requireNoDiagnosticRequests(t, target, targetUDP)
}

func runDiagnosticEnvelope(ctx context.Context, transport *diagnosticKDCTransport, payload []byte, realm string) error {
	msg, err := types.NewKDCProxyMessage(payload, realm, 0)
	if err != nil {
		return fmt.Errorf("frame fixture envelope: %w", err)
	}
	body, err := msg.Marshal()
	if err != nil {
		return fmt.Errorf("encode fixture envelope: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, diagnosticProxyURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create fixture request: %w", err)
	}
	return transport.run(ctx, func() error {
		response, err := transport.RoundTrip(request)
		if err != nil {
			return err
		}
		if err := response.Body.Close(); err != nil {
			return fmt.Errorf("close fixture reply: %w", err)
		}
		return nil
	})
}
