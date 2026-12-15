package sspimachine

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/credentialbackend"
	krbgss "github.com/otuschhoff/gokrb5/v9/gssapi"
	"github.com/otuschhoff/gokrb5/v9/iana/flags"
	"github.com/otuschhoff/gokrb5/v9/types"
	"github.com/otuschhoff/ldap/v3"
)

type fakeProvider struct {
	session      *fakeSession
	identity     Identity
	calls        int
	err          error
	afterAcquire func()
}

func (p *fakeProvider) acquire(context.Context, Options) (*fakeSession, Identity, error) {
	p.calls++
	if p.afterAcquire != nil {
		p.afterAcquire()
	}
	return p.session, p.identity, p.err
}

type fakeSession struct {
	peer, codec                 *krbgss.SecurityContext
	proof                       attributes
	steps, closeCount           int
	initErr, proofErr, closeErr error
	binding                     []byte
	boundTarget                 string
	iterations                  int
	moreForever                 bool
	send, receive               uint32
	afterInit                   func()
}

func (s *fakeSession) initialize(_ context.Context, target string, input, binding []byte, _ bool) ([]byte, bool, error) {
	s.steps++
	s.boundTarget, s.binding = target, bytes.Clone(binding)
	if s.afterInit != nil {
		s.afterInit()
	}
	if s.initErr != nil {
		return nil, false, s.initErr
	}
	if s.steps == 1 {
		return []byte("synthetic-initial-token"), true, nil
	}
	if len(input) == 0 {
		return nil, false, errors.New("missing server continuation")
	}
	if s.moreForever || s.steps < s.iterations {
		return []byte("synthetic-continuation"), true, nil
	}
	return nil, false, nil
}

func (s *fakeSession) attributes(context.Context) (attributes, error) { return s.proof, s.proofErr }
func (s *fakeSession) wrap(body []byte, confidential bool, sequence uint32) ([]byte, error) {
	if sequence != s.send {
		return nil, errors.New("incorrect native sender sequence")
	}
	token, err := s.codec.Wrap(body, confidential)
	if err == nil {
		s.send++
	}
	return token, err
}

func (s *fakeSession) unwrap(body []byte, sequence uint32) ([]byte, bool, error) {
	if sequence != s.receive {
		return nil, false, errors.New("incorrect native receiver sequence")
	}
	plain, confidential, err := s.codec.Unwrap(body)
	if err == nil {
		s.receive++
	}
	return plain, confidential, err
}

func (s *fakeSession) close() error {
	s.closeCount++
	return s.closeErr
}

func fakeMachine(t *testing.T) (Options, *fakeProvider) {
	t.Helper()
	key := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{42}, 32)}
	client, err := krbgss.NewSecurityContext(key, true, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	peer, err := krbgss.NewSecurityContext(key, false, 0, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Domain: "example.test", DC: "dc.example.test", ServiceName: "adbind-fixture", Protection: "gss_seal"}
	return opts, &fakeProvider{
		identity: Identity{Domain: opts.Domain, FlatDomain: "EXAMPLE", Computer: "HOST", ServiceSID: "synthetic-service-sid"},
		session: &fakeSession{codec: client, peer: peer, iterations: 2, proof: attributes{
			Package: "Kerberos", Client: "HOST$@EXAMPLE.TEST", Server: "ldap/dc.example.test@EXAMPLE.TEST",
			Mutual: true, Replay: true, Sequence: true, Integrity: true, Confidential: true,
			Trailer: 60, KeyBits: 256, Expires: time.Now().Add(time.Hour),
		}},
	}
}

func newFakeClient(t *testing.T, opts Options, provider *fakeProvider) *Client {
	t.Helper()
	var state *tls.ConnectionState
	if opts.Protection == "tls" {
		ca := testcert.NewAuthority(t, nil)
		cert := ca.Server(t, opts.DC, nil).Leaf
		state = &tls.ConnectionState{
			HandshakeComplete: true, Version: tls.VersionTLS12,
			PeerCertificates: []*x509.Certificate{cert}, VerifiedChains: [][]*x509.Certificate{{cert, ca.Certificate}},
		}
	}
	client, err := acquire(t.Context(), opts, state, provider)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := client.DeleteSecContext(); err != nil {
			t.Error(err)
		}
	})
	if opts.Protection == "gss_seal" {
		if err := client.RequireConfidentiality(); err != nil {
			t.Fatal(err)
		}
	}
	return client
}

func establish(t *testing.T, client *Client) {
	t.Helper()
	target := "ldap/" + client.options.DC + "@EXAMPLE.TEST"
	token, more, err := client.InitSecContext(target, nil)
	clear(token)
	if err != nil || !more {
		t.Fatal("initial context", err)
	}
	token, more, err = client.InitSecContext(target, []byte("synthetic-server-token"))
	clear(token)
	if err != nil || more {
		t.Fatal("final context", err)
	}
}

func negotiate(t *testing.T, client *Client, peer *krbgss.SecurityContext) {
	t.Helper()
	offer, err := peer.Wrap([]byte{7, 0x10, 0, 0}, false)
	if err != nil {
		t.Fatal(err)
	}
	selection, err := client.NegotiateSaslAuth(offer, "")
	if err != nil {
		t.Fatal(err)
	}
	plain, sealed, err := peer.Unwrap(selection)
	expected := []byte{1, 0, 0, 0}
	if client.confidential {
		expected = []byte{4, 0x10, 0, 0}
	}
	if err != nil || sealed || !bytes.Equal(plain, expected) {
		t.Fatal("selection integrity/layer", plain, sealed, err)
	}
	if _, err := client.Identity(); err == nil {
		t.Fatal("unconfirmed server bind exposed machine authority")
	}
	if err := client.ConfirmBind(); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Identity(); err == nil {
		t.Fatal("bind without authoritative directory proof exposed machine identity")
	}
	if err := client.confirmDirectory(fakeAccount()); err != nil {
		t.Fatal(err)
	}
}

func fakeAccount() *ldap.Entry {
	sid := make([]byte, 28)
	sid[0], sid[1], sid[7] = 1, 5, 5
	for index, value := range []uint32{21, 5, 7, 6, 1001} {
		binary.LittleEndian.PutUint32(sid[8+index*4:], value)
	}
	return ldap.NewEntry("CN=HOST,OU=Computers,DC=example,DC=test", map[string][]string{
		"objectClass": {"top", "person", "user", "computer"}, "sAMAccountName": {"HOST$"},
		"userAccountControl": {"4096"}, "objectGUID": {string(bytes.Repeat([]byte{42}, 16))}, "objectSid": {string(sid)},
	})
}

func TestSSPIReleaseGatePreventsCredentialAndNetworkAcquisition(t *testing.T) {
	opts, _ := fakeMachine(t)
	if client, err := New(t.Context(), opts, nil); client != nil || !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatal("native constructor bypassed qualification", err)
	}
	if conn, raw, err := Dial(t.Context(), opts, "ldap://dc.example.test", nil, nil, true); conn != nil || raw != nil || !errors.Is(err, credentialbackend.ErrUnavailable) {
		t.Fatal("native transport bypassed qualification", err)
	}
	for _, mutate := range []func(*Options){
		func(o *Options) { o.DC = "192.0.2.1" },
		func(o *Options) { o.DC = "dc.example.test@evil" },
		func(o *Options) { o.Domain = "EXAMPLE.TEST" },
		func(o *Options) { o.Domain = "127.0.0.1" },
		func(o *Options) { o.ServiceName = "LocalSystem\\account" },
		func(o *Options) { o.Protection = "plaintext" },
	} {
		invalid := opts
		mutate(&invalid)
		if _, err := New(t.Context(), invalid, nil); err == nil || errors.Is(err, credentialbackend.ErrUnavailable) {
			t.Fatal("invalid machine options were not diagnosed", invalid, err)
		}
	}
}

func TestSSPIMachineContextNegotiatesAndOwnsConfidentiality(t *testing.T) {
	for _, protection := range []string{"tls", "gss_seal"} {
		t.Run(protection, func(t *testing.T) {
			opts, source := fakeMachine(t)
			opts.Protection = protection
			client := newFakeClient(t, opts, source)
			if _, err := client.Identity(); err == nil {
				t.Fatal("unverified machine identity was exposed")
			}
			establish(t, client)
			negotiate(t, client, source.session.peer)
			identity, err := client.Identity()
			if err != nil || identity.Backend != credentialbackend.SSPI || identity.Principal != "HOST$@EXAMPLE.TEST" {
				t.Fatal("confirmed machine identity", identity, err)
			}
			switch protection {
			case "tls":
				if len(source.session.binding) <= 32 {
					t.Fatal("TLS did not pass endpoint channel binding to native context")
				}
				if _, _, err := client.SealLimits(); err == nil {
					t.Fatal("TLS/no-layer session reported SASL confidentiality")
				}
			case "gss_seal":
				send, receive, err := client.SealLimits()
				if err != nil || send != maxToken-60 || receive != maxToken {
					t.Fatal("incorrect actual security trailer limits", send, receive, err)
				}
				token, err := client.Wrap([]byte("synthetic LDAP query"))
				if err != nil {
					t.Fatal(err)
				}
				plain, sealed, err := source.session.peer.Unwrap(token)
				if err != nil || !sealed || string(plain) != "synthetic LDAP query" {
					t.Fatal("outgoing confidentiality", err)
				}
				reply, err := source.session.peer.Wrap([]byte("synthetic LDAP response"), true)
				if err != nil {
					t.Fatal(err)
				}
				plain, err = client.Unwrap(reply)
				if err != nil || string(plain) != "synthetic LDAP response" {
					t.Fatal("incoming confidentiality", err)
				}
			}
			if err := client.DeleteSecContext(); err != nil || source.session.closeCount != 1 {
				t.Fatal("credential/context owner not released", err)
			}
			if err := client.DeleteSecContext(); err != nil || source.session.closeCount != 1 {
				t.Fatal("duplicate credential release", err)
			}
		})
	}
}

func TestSSPIRejectsUnprovenContextAttributes(t *testing.T) {
	for _, mutate := range []func(*attributes){
		func(a *attributes) { a.Package = "NTLM" },
		func(a *attributes) { a.Delegated = true },
		func(a *attributes) { a.Client = "user@EXAMPLE.TEST" },
		func(a *attributes) { a.Client = "HOST$@OTHER.TEST" },
		func(a *attributes) { a.Server = "ldap/other.example.test@EXAMPLE.TEST" },
		func(a *attributes) { a.Server = "ldap/dc.example.test@OTHER.TEST" },
		func(a *attributes) { a.Mutual = false },
		func(a *attributes) { a.Replay = false },
		func(a *attributes) { a.Sequence = false },
		func(a *attributes) { a.Integrity = false },
		func(a *attributes) { a.Confidential = false },
		func(a *attributes) { a.Trailer = 0 },
		func(a *attributes) { a.KeyBits = 56 },
		func(a *attributes) { a.KeyBits = 0 },
		func(a *attributes) { a.Block = maxToken },
		func(a *attributes) { a.Expires = time.Now().Add(-time.Second) },
	} {
		opts, source := fakeMachine(t)
		mutate(&source.session.proof)
		client := newFakeClient(t, opts, source)
		token, _, err := client.InitSecContext("ldap/dc.example.test@EXAMPLE.TEST", nil)
		clear(token)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := client.InitSecContext("ldap/dc.example.test@EXAMPLE.TEST", []byte("server")); err == nil || source.session.closeCount != 1 {
			t.Fatal("unproven native attributes retained credentials", source.session.proof, err)
		}
	}
}

func TestSSPIRejectsUnsafeSASLLayersAndAuthorization(t *testing.T) {
	for _, offer := range [][]byte{{1, 0, 0, 0}, {2, 0x10, 0, 0}, {4, 0, 0, 60}, {8, 0x10, 0, 0}, {4, 0x10, 0}, {4, 0x10, 0, 0, 0}} {
		opts, source := fakeMachine(t)
		client := newFakeClient(t, opts, source)
		establish(t, client)
		token, err := source.session.peer.Wrap(offer, false)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.NegotiateSaslAuth(token, ""); err == nil || source.session.closeCount != 1 {
			t.Fatal("unsafe SASL layer accepted", offer, err)
		}
	}
	opts, source := fakeMachine(t)
	client := newFakeClient(t, opts, source)
	establish(t, client)
	if _, err := client.NegotiateSaslAuth([]byte("offer"), "another-user"); err == nil || source.session.closeCount != 1 {
		t.Fatal("alternate authorization identity was accepted", err)
	}
}

func TestSSPIRejectsReplayTamperSigningOnlyAndExpiredSequences(t *testing.T) {
	for _, kind := range []string{"tamper", "replay", "signing", "receiver-exhaustion", "sender-exhaustion", "expiry", "oversized-send", "oversized-receive"} {
		t.Run(kind, func(t *testing.T) {
			opts, source := fakeMachine(t)
			client := newFakeClient(t, opts, source)
			establish(t, client)
			negotiate(t, client, source.session.peer)
			token, err := source.session.peer.Wrap([]byte("response"), kind != "signing")
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "tamper":
				token[len(token)-1] ^= 1
			case "replay":
				if _, unwrapErr := client.Unwrap(token); unwrapErr != nil {
					t.Fatal(unwrapErr)
				}
			case "receiver-exhaustion":
				client.receiver = math.MaxUint32 + 1
			case "sender-exhaustion":
				client.sender = math.MaxUint32 + 1
			case "expiry":
				client.expires = time.Now().Add(-time.Second)
			case "oversized-receive":
				token = make([]byte, maxToken+1)
			}
			if kind == "sender-exhaustion" || kind == "oversized-send" {
				message := []byte("query")
				if kind == "oversized-send" {
					message = make([]byte, maxToken)
				}
				_, err = client.Wrap(message)
			} else {
				_, err = client.Unwrap(token)
			}
			if err == nil || source.session.closeCount != 1 {
				t.Fatal("invalid confidentiality token retained native ownership", err)
			}
		})
	}
}

func TestSSPIAcquisitionCancellationAndFailureCleanup(t *testing.T) {
	for _, kind := range []string{"wrong-domain", "missing-sid", "provider-error", "cancelled-acquire", "cancelled-context", "invalid-options"} {
		t.Run(kind, func(t *testing.T) {
			opts, source := fakeMachine(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch kind {
			case "wrong-domain":
				source.identity.Domain = "other.test"
			case "missing-sid":
				source.identity.ServiceSID = ""
			case "provider-error":
				source.err = errors.New("synthetic provider failure")
			case "cancelled-acquire":
				source.afterAcquire = cancel
			case "cancelled-context":
				source.session.afterInit = cancel
			case "invalid-options":
				opts.Protection = "none"
			}
			client, err := acquire(ctx, opts, nil, source)
			if kind == "cancelled-context" {
				if err != nil {
					t.Fatal(err)
				}
				if confidentialityErr := client.RequireConfidentiality(); confidentialityErr != nil {
					t.Fatal(confidentialityErr)
				}
				_, _, err = client.InitSecContext("ldap/dc.example.test@EXAMPLE.TEST", nil)
			}
			if err == nil || (kind != "invalid-options" && source.session.closeCount != 1) ||
				(kind == "invalid-options" && source.calls != 0) {
				t.Fatal("acquisition failure leaked or bypassed validation", kind, err, source.calls, source.session.closeCount)
			}
		})
	}
}

func TestSSPIRejectsWrongTargetAndContinuationExhaustion(t *testing.T) {
	opts, source := fakeMachine(t)
	client := newFakeClient(t, opts, source)
	if _, _, err := client.InitSecContextWithOptions("ldap/other.example.test@EXAMPLE.TEST", nil, []int{flags.APOptionMutualRequired}); err == nil {
		t.Fatal("cross-DC target accepted")
	}
	opts, source = fakeMachine(t)
	source.session.moreForever = true
	client = newFakeClient(t, opts, source)
	for step := range 9 {
		var input []byte
		if step != 0 {
			input = []byte("continuation")
		}
		_, _, err := client.InitSecContext("ldap/dc.example.test@EXAMPLE.TEST", input)
		if step < 8 && err != nil || step == 8 && err == nil {
			t.Fatal("continuation bound", step, err)
		}
	}
	if source.session.steps != 8 || source.session.closeCount != 1 {
		t.Fatal("continuation exhaustion did not release owner")
	}
	if !strings.Contains(client.String(), "gss_seal") {
		t.Fatal("non-secret context description")
	}
}

func TestSSPIProviderFailureAndCleanupErrorsRemainVisible(t *testing.T) {
	failure := errors.New("synthetic context failure")
	cleanup := errors.New("synthetic native cleanup failure")
	for _, stage := range []string{"initialize", "attributes"} {
		t.Run(stage, func(t *testing.T) {
			opts, source := fakeMachine(t)
			client, err := acquire(t.Context(), opts, nil, source)
			if err != nil {
				t.Fatal(err)
			}
			if confidentialityErr := client.RequireConfidentiality(); confidentialityErr != nil {
				t.Fatal(confidentialityErr)
			}
			if stage == "initialize" {
				source.session.initErr = failure
			} else {
				source.session.proofErr = failure
				if _, _, initContextErr := client.InitSecContext("ldap/dc.example.test@EXAMPLE.TEST", nil); initContextErr != nil {
					t.Fatal(initContextErr)
				}
			}
			source.session.closeErr = cleanup
			var input []byte
			if stage == "attributes" {
				input = []byte("server-token")
			}
			_, _, err = client.InitSecContext("ldap/dc.example.test@EXAMPLE.TEST", input)
			if !errors.Is(err, failure) || !errors.Is(err, cleanup) || source.session.closeCount != 1 {
				t.Fatal("native failure or cleanup error was hidden", err)
			}
			if err := client.DeleteSecContext(); !errors.Is(err, cleanup) || source.session.closeCount != 1 {
				t.Fatal("cleanup retry hid a failure or double-freed the owner", err)
			}
		})
	}
}

func TestSSPIAcquisitionRejectsMissingOwner(t *testing.T) {
	opts, source := fakeMachine(t)
	source.session = nil
	client, err := acquire(t.Context(), opts, nil, source)
	if client != nil || err == nil || !strings.Contains(err.Error(), "no credential owner") {
		t.Fatalf("acquire without a session: client=%v, error=%v", client, err)
	}
}

func TestSSPIRejectsNonMutualAndDelegationOptionsBeforeNativeCall(t *testing.T) {
	for _, options := range [][]int{nil, {0}, {flags.APOptionMutualRequired, 1}} {
		opts, source := fakeMachine(t)
		client := newFakeClient(t, opts, source)
		if _, _, err := client.InitSecContextWithOptions("ldap/dc.example.test@EXAMPLE.TEST", nil, options); err == nil ||
			source.session.steps != 0 || source.session.closeCount != 1 {
			t.Fatal("unsafe context options reached SSPI", options, err)
		}
	}
}

func TestSSPICancelledConstructorAndExpiredIdentityFailExplicitly(t *testing.T) {
	opts, source := fakeMachine(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := New(ctx, opts, nil); !errors.Is(err, context.Canceled) {
		t.Fatal("constructor lost caller cancellation", err)
	}
	if _, _, err := Dial(ctx, opts, "ldap://dc.example.test", nil, nil, true); !errors.Is(err, context.Canceled) {
		t.Fatal("dial lost caller cancellation", err)
	}
	client := newFakeClient(t, opts, source)
	establish(t, client)
	negotiate(t, client, source.session.peer)
	client.expires = time.Now().Add(-time.Second)
	if _, err := client.Identity(); err == nil || source.session.closeCount != 1 {
		t.Fatal("expired context exposed directory authority", err)
	}
}
