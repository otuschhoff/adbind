package krb5

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/gokrb5/v9/client"
	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func TestExtractRealmFromKRBRequest_ASReq(t *testing.T) {
	req := messages.ASReq{
		KDCReqFields: messages.KDCReqFields{
			PVNO:    5,
			MsgType: 10,
			ReqBody: messages.KDCReqBody{
				Realm: "EXAMPLE.COM",
				CName: types.PrincipalName{NameType: 1, NameString: []string{"user"}},
				SName: types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", "EXAMPLE.COM"}},
				Nonce: 1,
				EType: []int32{18},
			},
		},
	}

	payload, err := req.Marshal()
	if err != nil {
		t.Fatalf("marshal ASReq failed: %v", err)
	}

	realm, reqType, err := extractRealmFromKRBRequest(payload)
	if err != nil {
		t.Fatalf("extractRealmFromKRBRequest failed: %v", err)
	}
	if realm != "EXAMPLE.COM" {
		t.Fatalf("expected realm EXAMPLE.COM, got %s", realm)
	}
	if reqType != "AS-REQ" {
		t.Fatalf("expected reqType AS-REQ, got %s", reqType)
	}
}

func TestExtractRealmFromKRBRequest_TGSReq(t *testing.T) {
	req := messages.TGSReq{
		KDCReqFields: messages.KDCReqFields{
			PVNO:    5,
			MsgType: 12,
			ReqBody: messages.KDCReqBody{
				Realm: "TRUSTED.EXAMPLE.NET",
				CName: types.PrincipalName{NameType: 1, NameString: []string{"user"}},
				SName: types.PrincipalName{NameType: 2, NameString: []string{"host", "srv.trusted.example.net"}},
				Nonce: 2,
				EType: []int32{18},
			},
		},
	}

	payload, err := req.Marshal()
	if err != nil {
		t.Fatalf("marshal TGSReq failed: %v", err)
	}

	realm, reqType, err := extractRealmFromKRBRequest(payload)
	if err != nil {
		t.Fatalf("extractRealmFromKRBRequest failed: %v", err)
	}
	if realm != "TRUSTED.EXAMPLE.NET" {
		t.Fatalf("expected realm TRUSTED.EXAMPLE.NET, got %s", realm)
	}
	if reqType != "TGS-REQ" {
		t.Fatalf("expected reqType TGS-REQ, got %s", reqType)
	}
}

func TestTCPFrameHelpers(t *testing.T) {
	payload := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	buf := &bytes.Buffer{}

	if err := writeTCPFrame(buf, payload); err != nil {
		t.Fatalf("writeTCPFrame failed: %v", err)
	}

	decoded, err := readTCPFrame(bufio.NewReader(buf))
	if err != nil {
		t.Fatalf("readTCPFrame failed: %v", err)
	}

	if !bytes.Equal(decoded, payload) {
		t.Fatalf("decoded payload mismatch: expected %v, got %v", payload, decoded)
	}
}

func TestTCPFrameRejectsOversizedLength(t *testing.T) {
	for _, size := range []uint32{0, maxKRBFrame + 1, 0xffffffff} {
		var header [4]byte
		binary.BigEndian.PutUint32(header[:], size)
		if _, err := readTCPFrame(bufio.NewReader(bytes.NewReader(header[:]))); err == nil {
			t.Fatal("invalid size accepted", size)
		}
	}
}

func closeProxyFixture(t *testing.T, closer io.Closer) {
	t.Helper()
	if err := closer.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Error(err)
	}
}

func writeProxyFixture(t *testing.T, writer io.Writer, data []byte) {
	t.Helper()
	n, err := writer.Write(data)
	if err != nil || n != len(data) {
		t.Fatalf("write proxy fixture: wrote %d of %d bytes: %v", n, len(data), err)
	}
}

func TestProxyCloseDrainsUDPAndIdleTCP(t *testing.T) {
	entered := make(chan struct{})
	exited := make(chan struct{})
	forward := func(ctx context.Context, _ []byte, _ string) ([]byte, string, string, error) {
		close(entered)
		defer close(exited)
		<-ctx.Done()
		return nil, "EXAMPLE.COM", "AS-REQ", ctx.Err()
	}
	reservedTCP, reservedUDP := nettest.ListenPair(t)
	if reservedTCP == nil || reservedUDP == nil {
		t.Fatal("paired KDC reservation returned a nil socket")
	}
	address := reservedTCP.Addr().String()
	if err := reservedTCP.Close(); err != nil {
		t.Fatal(err)
	}
	if err := reservedUDP.Close(); err != nil {
		t.Fatal(err)
	}
	service, err := StartProxyServiceWithForwarder(nil, address, netutil.Limits{ShutdownTimeout: time.Second}, forward)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeProxyFixture(t, service) })
	tcp, err := net.Dial("tcp", service.tcpLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeProxyFixture(t, tcp) })
	writeProxyFixture(t, tcp, []byte{0, 0})
	udp, err := net.Dial("udp", service.udpConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { closeProxyFixture(t, udp) })
	writeProxyFixture(t, udp, []byte{1})
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("worker not started")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
	default:
		t.Fatal("worker leaked")
	}
	if deadlineErr := tcp.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	if _, err := tcp.Read(make([]byte, 1)); err == nil {
		t.Fatal("idle connection leaked")
	}
	if err := service.Close(); err != nil {
		t.Fatal(err)
	}
	connections, workers, size := service.work.Snapshot()
	if connections != 0 || workers != 0 || size != 0 {
		t.Fatal("proxy resources not drained")
	}
}

func TestForwardContextCancelsHungKDC(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer closeProxyFixture(t, listener)
	entered := make(chan struct{})
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer closeProxyFixture(t, conn)
		if _, frameErr := readTCPFrame(bufio.NewReader(conn)); frameErr != nil {
			t.Errorf("read upstream request: %v", frameErr)
			return
		}
		close(entered)
		if deadlineErr := conn.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
			t.Errorf("set upstream read deadline: %v", deadlineErr)
			return
		}
		if _, readErr := conn.Read(make([]byte, 1)); !errors.Is(readErr, io.EOF) {
			t.Errorf("upstream read after cancellation: %v", readErr)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, _, err := (topology{}).raceForward(ctx, []byte{1}, []string{listener.Addr().String()}, "EXAMPLE.COM", "AS-REQ", "tcp")
		done <- err
	}()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("upstream not started")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancellation lost")
		}
	case <-time.After(time.Second):
		t.Fatal("forwarding hung")
	}
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.Fatal("upstream connection leaked")
	}
}

type observedKDCTransport struct {
	transport contextKDCTransport
	entered   chan struct{}
	once      sync.Once
}

func (transport *observedKDCTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.once.Do(func() { close(transport.entered) })
	return transport.transport.RoundTrip(request)
}

func TestPinnedKerberosLoginUsesCancellableTransport(t *testing.T) {
	listener, udp := nettest.ListenPair(t)
	if listener == nil || udp == nil {
		t.Fatal("paired KDC reservation returned a nil socket")
	}
	defer closeProxyFixture(t, listener)
	defer closeProxyFixture(t, udp)
	reply := messages.NewKRBError(types.PrincipalName{NameType: 2, NameString: []string{"krbtgt", "EXAMPLE.COM"}},
		"EXAMPLE.COM", errorcode.KRB_ERR_RESPONSE_TOO_BIG, "synthetic TCP fallback")
	response, err := reply.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	udpResult := make(chan error, 1)
	go func() {
		if deadlineErr := udp.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
			udpResult <- deadlineErr
			return
		}
		payload := make([]byte, 65535)
		count, remote, err := udp.ReadFromUDP(payload)
		if err == nil {
			realm, kind, requestErr := extractRealmFromKRBRequest(payload[:count])
			switch {
			case requestErr != nil:
				err = requestErr
			case realm != "EXAMPLE.COM" || kind != "AS-REQ":
				err = fmt.Errorf("unexpected UDP Kerberos fixture request")
			default:
				_, err = udp.WriteToUDP(response, remote)
			}
		}
		udpResult <- err
	}()
	entered := make(chan struct{})
	drained := make(chan struct{})
	go func() {
		defer close(drained)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer closeProxyFixture(t, conn)
		if _, frameErr := readTCPFrame(bufio.NewReader(conn)); frameErr != nil {
			t.Errorf("read upstream request: %v", frameErr)
			return
		}
		close(entered)
		if deadlineErr := conn.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
			t.Errorf("set upstream read deadline: %v", deadlineErr)
			return
		}
		if _, readErr := conn.Read(make([]byte, 1)); !errors.Is(readErr, io.EOF) {
			t.Errorf("upstream read after cancellation: %v", readErr)
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	config := krbconfig.New()
	config.LibDefaults.DNSLookupKDC = false
	config.LibDefaults.DefaultRealm = "EXAMPLE.COM"
	ensureRealmKDCs(config, "EXAMPLE.COM", []string{contextKDCURL})
	transport := &observedKDCTransport{transport: contextKDCTransport{ctx: ctx, override: listener.Addr().String()}, entered: make(chan struct{})}
	kerberos, clientErr := client.NewWithPassword("user", "EXAMPLE.COM", []byte("synthetic-secret"), config, client.DisablePAReqEncPARep(true), client.KKDCPClient(&http.Client{Transport: transport}))
	if clientErr != nil {
		t.Fatal(clientErr)
	}
	defer kerberos.Destroy()
	done := make(chan error, 1)
	go func() { done <- kerberos.Login() }()
	select {
	case <-transport.entered:
	case err := <-done:
		t.Fatalf("library login failed before invoking pinned transport: %v", err)
	case <-time.After(time.Second):
		t.Fatal("library transport not invoked")
	}
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("pinned transport failed before TCP fallback: %v", err)
	case <-time.After(time.Second):
		t.Fatal("pinned transport invoked but TCP fallback did not reach fixture")
	}
	if err := <-udpResult; err != nil {
		t.Fatalf("UDP response-too-big fixture failed: %v", err)
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("hung login succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("library login ignored cancellation")
	}
	select {
	case <-drained:
	case <-time.After(time.Second):
		t.Fatal("library connection leaked")
	}
}

func TestProxyTCPUnreadResponseExpires(t *testing.T) {
	service := &ProxyService{work: netutil.NewWork(netutil.Limits{IOTimeout: 20 * time.Millisecond}), forward: func(context.Context, []byte, string) ([]byte, string, string, error) {
		return []byte{1}, "EXAMPLE.COM", "AS-REQ", nil
	}}
	left, right := net.Pipe()
	defer closeProxyFixture(t, right)
	done := make(chan struct{})
	go func() { defer close(done); defer closeProxyFixture(t, left); service.handleTCPConnection(left) }()
	if deadlineErr := right.SetWriteDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
		t.Fatal(deadlineErr)
	}
	if err := writeTCPFrame(right, []byte{1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("unread response hung")
	}
	_, workers, size := service.work.Snapshot()
	if workers != 0 || size != 0 {
		t.Fatal("response credit leaked")
	}
}

func TestProxyRejectsByteOverloadBeforeFrame(t *testing.T) {
	service := &ProxyService{work: netutil.NewWork(netutil.Limits{MaxBytes: 1})}
	left, right := net.Pipe()
	defer closeProxyFixture(t, right)
	done := make(chan struct{})
	go func() { defer close(done); defer closeProxyFixture(t, left); service.handleTCPConnection(left) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("overload waited for an unbounded frame")
	}
}

func TestContextServiceDestroysOwnedClients(t *testing.T) {
	service := NewContextService(context.Background(), nil, Config{}, "")
	owned, err := client.NewWithPassword("owned", "EXAMPLE.COM", []byte("synthetic-secret"), krbconfig.New())
	if err != nil {
		t.Fatal(err)
	}
	service.ownedClients = append(service.ownedClients, owned)
	service.Close()
	service.Close()
	if _, _, err := service.GetOrCreateClient(Config{}, "", false); !errors.Is(err, context.Canceled) {
		t.Fatal("closed session admitted client creation", err)
	}
	if service.operationCtx.Err() != context.Canceled || len(service.ownedClients) != 0 || owned.Credentials().UserName() != "" {
		t.Fatal("owned credentials/session not destroyed")
	}
}

func TestContextConfigCannotEscapeThroughOtherRealms(t *testing.T) {
	config := krbconfig.New()
	ensureRealmKDCs(config, "EXAMPLE.COM", []string{"must-not-dial.invalid:88"})
	ensureRealmKDCs(config, "CHILD.EXAMPLE.COM", []string{"must-not-dial-child.invalid:88"})
	restrictContextKDCs(config)
	if config.LibDefaults.DNSLookupKDC {
		t.Fatal("native DNS KDC discovery left enabled")
	}
	for _, realm := range config.Realms {
		if len(realm.KDC) != 1 || realm.KDC[0] != contextKDCURL {
			t.Fatal("realm retained an unowned transport", realm.Realm)
		}
	}
}
