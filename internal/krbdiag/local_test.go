package krbdiag

import (
	"context"
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

func TestCheckedGSSTokenDiscardsFailedToken(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		cause := errors.New("stop gss token")
		ctx, cancel := context.WithTimeoutCause(t.Context(), time.Second, cause)
		defer cancel()
		localErr := errors.New("gss token failed")
		token, more, err := checkedGSSToken(ctx, func() ([]byte, bool, error) {
			<-ctx.Done()
			return []byte("unpublishable"), true, localErr
		})
		if token != nil || more {
			t.Fatalf("failed GSS call returned token=%q, more=%t", token, more)
		}
		if !errors.Is(err, context.DeadlineExceeded) || !errors.Is(err, cause) || !errors.Is(err, localErr) {
			t.Fatalf("GSS token error lost its causes: %v", err)
		}
	})
}

func TestLoadDiagnosticKerberosAdmission(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancelCause(t.Context())
	cause := errors.New("stop local setup")
	cancel(cause)
	path := t.TempDir() + "/missing"
	logger := log.New(io.Discard, "", 0)
	const realm = "TEST"
	cl, err := loadDiagnosticKerberos(ctx, nil, "user", realm, path, path, logger)
	if cl != nil || !errors.Is(err, cause) || !errors.Is(err, context.Canceled) || errors.Is(err, os.ErrNotExist) {
		t.Fatalf("canceled load = %v, %v", cl, err)
	}
	cl, err = loadDiagnosticKerberos(t.Context(), nil, "user", realm, path, path, logger)
	if cl != nil || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("admitted missing keytab = %v, %v", cl, err)
	}
}

func TestLoadDiagnosticKerberosConfiguration(t *testing.T) {
	t.Parallel()
	_, kt, key := diagnosticKDCFixture(t, "127.0.0.1:88", 0)
	defer clear(key.KeyValue)
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	dir := t.TempDir()
	keytabPath := filepath.Join(dir, "test.keytab")
	configPath := filepath.Join(dir, "krb5.conf")
	if writeErr := os.WriteFile(keytabPath, body, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	logger := log.New(io.Discard, "", 0)
	cl, err := loadDiagnosticKerberos(t.Context(), nil, fixtureUser, fixtureRealm, keytabPath, configPath, logger)
	if cl != nil || err == nil || !strings.HasPrefix(err.Error(), "load krb5.conf:") {
		t.Fatalf("missing krb5.conf = %v, %v", cl, err)
	}
	cfg := "[libdefaults]\n default_realm = HOME.TEST\n[realms]\n HOME.TEST = {\n  kdc = 127.0.0.1:88\n }\n"
	if writeErr := os.WriteFile(configPath, []byte(cfg), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	cl, err = loadDiagnosticKerberos(t.Context(), nil, fixtureUser, fixtureRealm, keytabPath, configPath, logger)
	if err != nil || cl == nil {
		t.Fatalf("valid local setup = %v, %v", cl, err)
	}
	cl.Destroy()
}

type localBindClient struct {
	init   func(string, []byte) ([]byte, bool, error)
	sasl   func([]byte, string) ([]byte, error)
	delete func() error
}

func (c localBindClient) InitSecContext(spn string, token []byte) ([]byte, bool, error) {
	return c.init(spn, token)
}

func (c localBindClient) InitSecContextWithOptions(spn string, token []byte, _ []int) ([]byte, bool, error) {
	return c.init(spn, token)
}

func (c localBindClient) NegotiateSaslAuth(token []byte, authzid string) ([]byte, error) {
	return c.sasl(token, authzid)
}

func (c localBindClient) DeleteSecContext() error { return c.delete() }

type localBindCase struct {
	name        string
	cancelAt    int
	wantPackets int
	wantCalls   int
	localError  bool
	cleanupErr  bool
}

func TestBindDiagnosticGSS(t *testing.T) {
	t.Parallel()
	for _, test := range []localBindCase{
		{name: "canceled-before-bind", cancelAt: -1, wantCalls: 0, wantPackets: 0, localError: false, cleanupErr: true},
		{name: "initial", cancelAt: 1, wantCalls: 1, wantPackets: 0, localError: false, cleanupErr: false},
		{name: "continuation", cancelAt: 2, wantCalls: 2, wantPackets: 1, localError: false, cleanupErr: false},
		{name: "continuation-error", cancelAt: 2, wantCalls: 2, wantPackets: 1, localError: true, cleanupErr: true},
		{name: "sasl", cancelAt: 3, wantCalls: 3, wantPackets: 2, localError: false, cleanupErr: false},
		{name: "cleanup", cancelAt: 4, wantCalls: 3, wantPackets: 3, localError: false, cleanupErr: true},
		{name: "complete-handshake", cancelAt: 0, wantCalls: 3, wantPackets: 3, localError: false, cleanupErr: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) { runLocalBindCase(t, test) })
		})
	}
}

const (
	localBindSPN       = "ldap/dc.test"
	localBindChallenge = "challenge"
	localBindToken     = "\x00\xff"
)

func runLocalBindCase(t *testing.T, test localBindCase) {
	t.Helper()
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	cause := errors.New("stop gss")
	localErr := errors.New("local gss failed")
	cleanupErr := errors.New("cleanup failed")
	if test.cancelAt == -1 {
		cancel(cause)
	}
	conn, peerDone := startLocalBindPeer()
	gate, entered := make(chan struct{}), make(chan struct{})
	atStep := func(at int) {
		if at == test.cancelAt {
			close(entered)
			<-gate
		}
	}
	var injectLocal, injectCleanup error
	if test.localError {
		injectLocal = localErr
	}
	if test.cleanupErr {
		injectCleanup = cleanupErr
	}
	client, counts := newLocalBindClient(t, atStep, injectLocal, injectCleanup)
	done := make(chan error, 1)
	go func() { done <- bindDiagnosticGSS(ctx, conn, client, localBindSPN) }()
	if test.cancelAt > 0 {
		cancelLocalBindAtGate(t, done, entered, func() { cancel(cause) })
		close(gate)
	}
	err := <-done
	closeErr := conn.Close()
	peer := <-peerDone
	if fixtureErr := errors.Join(closeErr, peer.err); fixtureErr != nil {
		t.Errorf("bind fixture failure: %v", fixtureErr)
	}
	if peer.packets != test.wantPackets || counts.calls != test.wantCalls || counts.deletes != 1 {
		t.Errorf("bind lifecycle: packets=%d counts=%+v", peer.packets, counts)
	}
	checkLocalBindError(t, test, err, cause, localErr, cleanupErr)
}

func cancelLocalBindAtGate(t *testing.T, done <-chan error, entered <-chan struct{}, cancel func()) {
	t.Helper()
	// Leave the socket open so transport cancellation cannot mask an extra write.
	synctest.Wait()
	select {
	case <-entered:
	default:
		t.Error("did not reach cancellation gate")
	}
	cancel()
	synctest.Wait()
	if len(done) != 0 {
		t.Error("bind returned before synchronous callback drained")
	}
}

func checkLocalBindError(t *testing.T, test localBindCase, err, cause, localErr, cleanupErr error) {
	t.Helper()
	if test.cancelAt == 0 && err != nil {
		t.Errorf("uncanceled bind failed: %v", err)
	}
	if test.cancelAt != 0 && (!errors.Is(err, context.Canceled) || !errors.Is(err, cause)) {
		t.Errorf("bind lost cancellation: %v", err)
	}
	if errors.Is(err, localErr) != test.localError || errors.Is(err, cleanupErr) != test.cleanupErr {
		t.Errorf("bind error chain: %v", err)
	}
}

type localBindCounts struct{ calls, deletes int }

func newLocalBindClient(
	t *testing.T, atStep func(int), localErr, cleanupErr error,
) (localBindClient, *localBindCounts) {
	t.Helper()
	counts := new(localBindCounts)
	return localBindClient{
		init: func(spn string, token []byte) ([]byte, bool, error) {
			wantInput := ""
			if counts.calls > 0 {
				wantInput = localBindChallenge
			}
			if spn != localBindSPN || string(token) != wantInput {
				t.Errorf("init arguments at round %d: %q, %q", counts.calls, spn, token)
			}
			counts.calls++
			atStep(counts.calls)
			if counts.calls == 2 {
				return []byte(localBindToken), false, localErr
			}
			return []byte(localBindToken), true, nil
		},
		sasl: func(token []byte, authzid string) ([]byte, error) {
			if counts.calls != 2 || string(token) != localBindChallenge || authzid != "" {
				t.Errorf("sasl arguments at round %d: %q, %q", counts.calls, token, authzid)
			}
			counts.calls++
			atStep(counts.calls)
			return []byte(localBindToken), nil
		},
		delete: func() error {
			counts.deletes++
			atStep(4)
			return cleanupErr
		},
	}, counts
}

type localBindPeerResult struct {
	packets int
	err     error
}

func startLocalBindPeer() (*ldap.Conn, <-chan localBindPeerResult) {
	left, right := net.Pipe()
	conn := ldap.NewConn(left, false)
	conn.Start()
	conn.SetTimeout(2 * time.Second)
	done := make(chan localBindPeerResult, 1)
	go func() {
		result := serveLocalBindPeer(right)
		result.err = errors.Join(result.err, right.Close())
		done <- result
	}()
	return conn, done
}

func serveLocalBindPeer(peer net.Conn) localBindPeerResult {
	var result localBindPeerResult
	for {
		packet, err := ber.ReadPacket(peer)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
			return result
		}
		if err != nil {
			result.err = err
			return result
		}
		result.packets++
		auth := packet.Children[1].Children[2]
		if len(auth.Children) != 2 || auth.Children[0].Data.String() != "GSSAPI" ||
			!slices.Equal(auth.Children[1].Data.Bytes(), []byte(localBindToken)) {
			result.err = errors.New("unexpected synthetic bind token")
			return result
		}
		if _, err := peer.Write(localBindReply(packet.Children[0], result.packets < 3)); err != nil {
			result.err = err
			return result
		}
	}
}

func localBindReply(messageID *ber.Packet, more bool) []byte {
	reply := ber.NewSequence("")
	reply.AppendChild(messageID)
	bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindResponse, nil, "")
	code := ldap.LDAPResultSuccess
	if more {
		code = ldap.LDAPResultSaslBindInProgress
	}
	bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, ""))
	bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", ""))
	if more {
		// The pinned bind loop reads its challenge from this response field.
		bind.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, ber.TagObjectDescriptor, localBindChallenge, ""))
	}
	reply.AppendChild(bind)
	return reply.Bytes()
}

func TestDiagnosticSPNStopsOnGSSCleanupFailure(t *testing.T) {
	t.Parallel()
	cause := errors.New("cleanup failed")
	calls := 0
	candidates := []string{"ldap/primary", "ldap/secondary"}
	spn, err := trySPNCandidates(t.Context(), candidates, "bind failed", func(string) error {
		calls++
		return &diagnosticGSSCleanupError{err: cause}
	})
	if spn != "" || calls != 1 || !errors.Is(err, cause) {
		t.Fatalf("cleanup failure retried or lost: spn=%q calls=%d err=%v", spn, calls, err)
	}
}
