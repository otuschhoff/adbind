package adclient_test

import (
	"bytes"
	"context"
	"errors"
	"net"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/adclient"
	"github.com/otuschhoff/adbind/ad/adtest"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/internal/kdc"
	"github.com/otuschhoff/adbind/ad/internal/testkdc"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/gokrb5/v9/crypto"
	krb5gssapi "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/keyusage"
	"github.com/otuschhoff/gokrb5/v9/messages"
	"github.com/otuschhoff/gokrb5/v9/spnego"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func testSessionServiceKey() types.EncryptionKey {
	return types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}
}

func makeSessionGSSBindHandler(t *testing.T, serviceKey types.EncryptionKey) func(context.Context, adtest.BindRequest) adtest.BindReply {
	t.Helper()
	var mu sync.Mutex
	step := 0
	var sessionKey types.EncryptionKey
	return func(_ context.Context, req adtest.BindRequest) adtest.BindReply {
		mu.Lock()
		defer mu.Unlock()
		switch step % 3 {
		case 0:
			var tok spnego.KRB5Token
			if err := tok.Unmarshal(req.Credentials); err != nil {
				t.Errorf("unmarshal AP-REQ token: %v", err)
				return adtest.BindReply{ResultCode: 49}
			}
			if err := tok.APReq.Ticket.Decrypt(serviceKey); err != nil {
				t.Errorf("decrypt ticket: %v", err)
				return adtest.BindReply{ResultCode: 49}
			}
			sessionKey = tok.APReq.Ticket.DecryptedEncPart.Key
			plain, err := crypto.DecryptEncPart(tok.APReq.EncryptedAuthenticator, sessionKey, keyusage.AP_REQ_AUTHENTICATOR)
			if err != nil {
				t.Errorf("decrypt authenticator: %v", err)
				return adtest.BindReply{ResultCode: 49}
			}
			var auth types.Authenticator
			if unmarshalErr := auth.Unmarshal(plain); unmarshalErr != nil {
				t.Errorf("unmarshal authenticator: %v", unmarshalErr)
				return adtest.BindReply{ResultCode: 49}
			}
			rep, err := messages.NewAPRepFromAuthenticator(auth, sessionKey, types.EncryptionKey{}, 1)
			if err != nil {
				t.Errorf("NewAPRepFromAuthenticator: %v", err)
				return adtest.BindReply{ResultCode: 49}
			}
			if auth.SubKey.KeyType != 0 {
				sessionKey = auth.SubKey
			}
			repTok := spnego.NewKRB5TokenAPREP(rep, false)
			encoded, err := repTok.Marshal()
			if err != nil {
				t.Errorf("marshal AP-REP: %v", err)
				return adtest.BindReply{ResultCode: 49}
			}
			step++
			return adtest.BindReply{ResultCode: 14, ServerSASLCreds: encoded}
		case 1:
			wrap := krb5gssapi.WrapToken{
				Flags:     0x01,
				EC:        12,
				SndSeqNum: 1,
				Payload:   []byte{1, 0, 0, 0},
			}
			if err := wrap.SetCheckSum(sessionKey, keyusage.GSSAPI_ACCEPTOR_SEAL); err != nil {
				t.Errorf("wrap checksum: %v", err)
				return adtest.BindReply{ResultCode: 49}
			}
			encoded, err := wrap.Marshal()
			if err != nil {
				t.Errorf("marshal wrap: %v", err)
				return adtest.BindReply{ResultCode: 49}
			}
			step++
			return adtest.BindReply{ResultCode: 14, ServerSASLCreds: encoded}
		default:
			step++
			return adtest.BindReply{ResultCode: 0}
		}
	}
}

func startSessionTestKDC(t *testing.T, password string) kerberos.KDCProviderFunc {
	t.Helper()
	key, _, err := crypto.GetKeyFromPassword([]byte(password), types.NewPrincipalName(1, "alice"), "EXAMPLE.TEST", 18, nil)
	if err != nil {
		t.Fatal(err)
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
				return
			}
			peers.Go(func() {
				defer func() { _ = peer.Close() }()
				_ = peer.SetDeadline(time.Now().Add(5 * time.Second))
				req, readErr := kdc.ReadFrame(peer)
				if readErr != nil {
					return
				}
				reply, repErr := testkdc.Reply(req, key,
					types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}, time.Hour)
				if repErr != nil {
					return
				}
				_ = kdc.WriteFrame(peer, reply)
			})
		}
	})
	t.Cleanup(func() {
		_ = listener.Close()
		peers.Wait()
	})
	addr := listener.Addr().String()
	return kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
		return []string{addr}, nil
	})
}

func TestOpenSessionAutoFallbackPasswordRetriesPersistAndClose(t *testing.T) {
	t.Parallel()

	const validPass = "session-pass-123"
	kdcProvider := startSessionTestKDC(t, validPass)

	srv := adtest.New(t, adtest.Options{
		DNSNames:    []string{"dc01.example.test"},
		StartTLS:    true,
		BindHandler: makeSessionGSSBindHandler(t, testSessionServiceKey()),
		RootDSE: ptrEntry(adtest.NewEntry("", map[string][]string{
			schema.RootDSEDefaultNamingContext: {"DC=example,DC=test"},
			schema.RootDSEDNSHostName:          {"dc01.example.test"},
		})),
	})

	resolver := staticDiscoveryResolver{
		srvs:  []*net.SRV{{Target: "dc01.example.test.", Port: 389, Priority: 0, Weight: 100}},
		hosts: map[string][]string{"dc01.example.test": {"127.0.0.1"}},
	}
	locator, err := discovery.New(discovery.Options{Domain: "example.test", Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = locator.Close(t.Context()) }()

	validity, cancel := context.WithCancel(t.Context())
	defer cancel()
	dummyAuth, err := adtest.NewAuthenticator(validity, "alice@EXAMPLE.TEST", "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}

	owner, err := adclient.New(adclient.Options{
		Locator:        locator,
		Authentication: dummyAuth,
		Realm:          "EXAMPLE.TEST",
		BaseDN:         "DC=example,DC=test",
		Trust:          srv.Trust(),
		Protection:     "tls",
		DialContext:    srv.DialContext,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(t.Context()) }()

	ccacheDest := filepath.Join(t.TempDir(), "session.ccache")
	promptCalls := 0
	var returnedSecrets [][]byte

	sess, err := adclient.OpenSession(t.Context(), adclient.SessionOptions{
		Owner:               owner,
		AuthSource:          adclient.SessionAuthAuto,
		KeytabPath:          filepath.Join(t.TempDir(), "missing.keytab"),
		CCachePath:          ccacheDest,
		ExpectedRealm:       "EXAMPLE.TEST",
		ExpectedPrincipal:   "alice@EXAMPLE.TEST",
		ExpectedBaseDN:      "DC=example,DC=test",
		MaxPasswordAttempts: 2,
		PersistTGT:          true,
		KDCProvider:         kdcProvider,
		PasswordPrompt: func(_ context.Context, attempt, _ int) (string, []byte, error) {
			promptCalls++
			var pw []byte
			if attempt == 1 {
				pw = []byte("wrong-password")
			} else {
				pw = []byte(validPass)
			}
			returnedSecrets = append(returnedSecrets, pw)
			return "alice@EXAMPLE.TEST", pw, nil
		},
	})
	if err != nil {
		t.Fatalf("OpenSession: %v", err)
	}

	if promptCalls != 2 {
		t.Fatalf("promptCalls = %d, want 2 (1 failed + 1 succeeded)", promptCalls)
	}
	// Every password slice returned by PasswordPrompt must be zeroed.
	for i, s := range returnedSecrets {
		if !bytes.Equal(s, make([]byte, len(s))) {
			t.Fatalf("prompt secret %d was not zeroed: %q", i, string(s))
		}
	}

	ev := sess.Evidence()
	if ev.Source != adclient.SessionAuthPassword ||
		ev.Principal != "alice@EXAMPLE.TEST" ||
		ev.Realm != "EXAMPLE.TEST" ||
		ev.ControllerFQDN != "dc01.example.test" ||
		ev.DefaultNamingContext != "DC=example,DC=test" {
		t.Fatalf("unexpected evidence: %+v", ev)
	}
	// Keytab failed + ccache failed + password attempt 1 failed + password attempt 2 succeeded.
	if len(ev.Attempts) != 4 {
		t.Fatalf("attempts = %+v, want 4", ev.Attempts)
	}
	if runtime.GOOS == "linux" && !ev.TGTPersisted {
		t.Fatalf("expected TGTPersisted=true on Linux, got evidence %+v", ev)
	}
	if sess.Pinned() == nil || sess.Owner() != owner || sess.Authenticator() == nil {
		t.Fatal("session accessors returned unexpected nil/mismatch")
	}

	writable, err := sess.OpenWritablePin(t.Context(), nil)
	if err != nil {
		t.Fatalf("OpenWritablePin: %v", err)
	}
	if writable.DirectoryMutator() == nil {
		t.Fatal("writable pin missing DirectoryMutator")
	}
	if closeErr := writable.Close(t.Context()); closeErr != nil {
		t.Fatalf("writable.Close: %v", closeErr)
	}

	// ClientFor(dryRun=true) returns Pinned() with no-op cleanup; session stays open.
	dryClient, dryCleanup, err := sess.ClientFor(t.Context(), true, nil)
	if err != nil || dryClient != sess.Pinned() {
		t.Fatalf("ClientFor(dryRun=true) = (%p, %v), want Pinned %p", dryClient, err, sess.Pinned())
	}
	if cleanErr := dryCleanup(t.Context()); cleanErr != nil {
		t.Fatalf("dryCleanup: %v", cleanErr)
	}

	// ClientFor(dryRun=false) opens a separate writable pin and closes only that pin.
	writeClient, writeCleanup, err := sess.ClientFor(t.Context(), false, nil)
	if err != nil || writeClient == sess.Pinned() || writeClient.DirectoryMutator() == nil {
		t.Fatalf("ClientFor(dryRun=false) = (%p, %v)", writeClient, err)
	}
	if cleanErr := writeCleanup(t.Context()); cleanErr != nil {
		t.Fatalf("writeCleanup: %v", cleanErr)
	}

	if closeErr := sess.Close(t.Context()); closeErr != nil {
		t.Fatalf("sess.Close: %v", closeErr)
	}
	// Second Close is idempotent; OpenWritablePin and ClientFor after Close return ErrClosed.
	if closeErr := sess.Close(t.Context()); closeErr != nil {
		t.Fatalf("second sess.Close: %v", closeErr)
	}
	if _, openErr := sess.OpenWritablePin(t.Context(), nil); !errors.Is(openErr, adclient.ErrClosed) {
		t.Fatalf("OpenWritablePin after Close err = %v, want ErrClosed", openErr)
	}
	if _, _, clientErr := sess.ClientFor(t.Context(), true, nil); !errors.Is(clientErr, adclient.ErrClosed) {
		t.Fatalf("ClientFor after Close err = %v, want ErrClosed", clientErr)
	}
	var nilSess *adclient.Session
	if _, nilErr := nilSess.OpenWritablePin(t.Context(), nil); !errors.Is(nilErr, adclient.ErrClosed) {
		t.Fatalf("nil OpenWritablePin err = %v, want ErrClosed", nilErr)
	}
	if nilSess.Pinned() != nil || nilSess.Owner() != nil || nilSess.Authenticator() != nil || nilSess.Evidence().Principal != "" {
		t.Fatal("nil Session accessors should return zero values")
	}

	// Interactive password slices must be zeroed even when PasswordPrompt or KDC dial panics.
	panicSecret := []byte("super-secret")
	_, promptPanicErr := adclient.OpenSession(t.Context(), adclient.SessionOptions{
		Owner:         owner,
		AuthSource:    adclient.SessionAuthPassword,
		ExpectedRealm: "EXAMPLE.TEST",
		KDCProvider:   kdcProvider,
		PasswordPrompt: func(context.Context, int, int) (string, []byte, error) {
			panic("prompt crashed")
		},
	})
	if promptPanicErr == nil {
		t.Fatal("expected error when PasswordPrompt panics")
	}
	_, dialPanicErr := adclient.OpenSession(t.Context(), adclient.SessionOptions{
		Owner:         owner,
		AuthSource:    adclient.SessionAuthPassword,
		ExpectedRealm: "EXAMPLE.TEST",
		KDCProvider:   kdcProvider,
		KDCDialContext: func(context.Context, string, string) (net.Conn, error) {
			panic("dialer crashed")
		},
		PasswordPrompt: func(context.Context, int, int) (string, []byte, error) {
			return "alice@EXAMPLE.TEST", panicSecret, nil
		},
	})
	if dialPanicErr == nil {
		t.Fatal("expected error when KDCDialContext panics")
	}
	if !bytes.Equal(panicSecret, make([]byte, len(panicSecret))) {
		t.Fatalf("interactive secret was not zeroed on KDC panic: %q", string(panicSecret))
	}
}
