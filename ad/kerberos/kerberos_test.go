package kerberos

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/internal/kdc"
	"github.com/otuschhoff/adbind/ad/internal/testkdc"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/gokrb5/v9/types"
)

func writeFixtureKeytab(t *testing.T, path, password string) types.EncryptionKey {
	t.Helper()
	kt := keytab.New()
	if err := kt.AddEntry("MACHINE$", "EXAMPLE.TEST", []byte(password), time.Now(), 1, 18); err != nil {
		t.Fatal(err)
	}
	data, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := os.WriteFile(path, data, 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	clear(data)
	key, _, err := kt.GetEncryptionKey(types.NewPrincipalName(1, "MACHINE$"), "EXAMPLE.TEST", 1, 18)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

type fixture struct {
	mu       sync.Mutex
	key      types.EncryptionKey
	requests atomic.Int32
	before   func(context.Context, []byte)
	reply    func([]byte, types.EncryptionKey, types.EncryptionKey) ([]byte, error)
	t        *testing.T
	workers  sync.WaitGroup
}

func (fixture *fixture) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	connection, peer := net.Pipe()
	fixture.workers.Add(1)
	go func() {
		defer fixture.workers.Done()
		defer func() { _ = peer.Close() }()
		var request []byte
		var err error
		if network == "tcp" {
			// A pipe reader is deliberately fragmented by the shared framing path.
			request, err = kdc.ReadFrame(bufio.NewReader(peer))
		} else {
			buffer := make([]byte, kdc.MaxFrame)
			var count int
			count, err = peer.Read(buffer)
			request = buffer[:count]
		}
		if err != nil {
			return // Cancellation/close is an expected synthetic peer outcome.
		}
		fixture.requests.Add(1)
		if fixture.before != nil {
			fixture.before(ctx, request)
		}
		fixture.mu.Lock()
		key := fixture.key
		fixture.mu.Unlock()
		serviceKey := types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{19}, 32)}
		var reply []byte
		if fixture.reply != nil {
			reply, err = fixture.reply(request, key, serviceKey)
		} else {
			reply, err = testkdc.Reply(request, key, serviceKey, time.Hour)
		}
		if err != nil {
			fixture.t.Error("synthetic KDC reply", err)
			_ = peer.Close()
			return
		}
		if network == "tcp" {
			_ = kdc.WriteFrame(peer, reply)
		} else {
			_, _ = peer.Write(reply)
		}
	}()
	return connection, nil
}

func fixtureOwner(t *testing.T, configure func(*Options), peer *fixture) (*Credentials, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "service.keytab")
	peer.t = t
	peer.key = writeFixtureKeytab(t, path, "synthetic initial secret")
	options := Options{
		Keytab: path, Principal: "MACHINE$@EXAMPLE.TEST", DialContext: peer.dial,
		KDCProvider: KDCProviderFunc(func(context.Context, string) ([]string, error) { return []string{"dc.example.test:88"}, nil }),
	}
	if configure != nil {
		configure(&options)
	}
	owner, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := owner.Close(ctx); err != nil {
			t.Error(err)
		}
		peer.workers.Wait()
	})
	return owner, path
}

func TestConstructorAndOpaqueSurface(t *testing.T) {
	provider := KDCProviderFunc(func(context.Context, string) ([]string, error) {
		t.Error("constructor did network work")
		return nil, nil
	})
	options := Options{Keytab: filepath.Join(t.TempDir(), "missing"), Principal: "mailer@EXAMPLE.TEST", KDCProvider: provider}
	owner, err := New(options)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := owner.Close(ctx); err != nil {
		t.Fatal("idle owner not fully closed", err)
	}
	if _, err := owner.Acquire(t.Context()); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	for _, invalid := range []Options{
		{Source: SourceKeytab},
		{Keytab: "relative", Principal: options.Principal, KDCProvider: provider},
		{Keytab: options.Keytab, Principal: "name@", KDCProvider: provider},
		{Keytab: options.Keytab, Principal: options.Principal, Realm: "OTHER.TEST", KDCProvider: provider},
		{Keytab: options.Keytab, Principal: "name@BAD REALM", KDCProvider: provider},
		{Keytab: options.Keytab, Principal: options.Principal, KDCProvider: provider, MaxClients: -1},
	} {
		if _, err := New(invalid); err == nil {
			t.Fatal("invalid options accepted", invalid)
		}
	}
	for _, value := range []any{Credentials{}, Lease{}, Ticket{}} {
		typ := reflect.TypeOf(value)
		for index := 0; index < typ.NumField(); index++ {
			field := typ.Field(index)
			if field.IsExported() && (strings.Contains(field.Type.String(), "client.Client") || strings.Contains(field.Name, "Key")) {
				t.Fatal("raw credential escaped", field)
			}
		}
	}
}

func TestScopedTicketCacheAndIndependentOwners(t *testing.T) {
	firstPeer, secondPeer := &fixture{}, &fixture{}
	first, _ := fixtureOwner(t, nil, firstPeer)
	second, _ := fixtureOwner(t, nil, secondPeer)
	lease, err := first.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	ticket, err := lease.ServiceTicket(t.Context(), "host/dc.example.test@EXAMPLE.TEST")
	if err != nil || ticket.Service != "host/dc.example.test" || ticket.Realm != "EXAMPLE.TEST" || !time.Now().Before(ticket.Expires) {
		t.Fatalf("scoped ticket: %+v %v", ticket, err)
	}
	before := firstPeer.requests.Load()
	again, err := first.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	again.Release()
	if _, ticketErr := lease.ServiceTicket(t.Context(), "host/dc.example.test@EXAMPLE.TEST"); ticketErr != nil || firstPeer.requests.Load() != before {
		t.Fatal("cached credentials/tickets not reused", ticketErr)
	}
	lease.Release()
	if closeErr := first.Close(t.Context()); closeErr != nil {
		t.Fatal(closeErr)
	}
	other, err := second.Acquire(t.Context())
	if err != nil {
		t.Fatal("closing first owner changed second", err)
	}
	defer other.Release()
	if _, err := other.ServiceTicket(t.Context(), "host/dc.example.test"); err != nil {
		t.Fatal(err)
	}
}

func TestRotationCapacityAndStaleLeases(t *testing.T) {
	peer := &fixture{}
	owner, path := fixtureOwner(t, func(options *Options) { options.MaxClients = 1 }, peer)
	old, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer old.Release()
	key := writeFixtureKeytab(t, path, "synthetic replacement")
	peer.mu.Lock()
	peer.key = key
	peer.mu.Unlock()
	if _, acquireErr := owner.Acquire(t.Context()); !errors.Is(acquireErr, ErrCapacity) {
		t.Fatal("retained generation ignored capacity", acquireErr)
	}
	if _, ticketErr := old.ServiceTicket(t.Context(), "host/dc.example.test"); !errors.Is(ticketErr, ErrCredentialsChanged) {
		t.Fatal("stale generation used", ticketErr)
	}
	old.Release()
	fresh, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal("replacement did not recover", err)
	}
	defer fresh.Release()
	if _, err := fresh.ServiceTicket(t.Context(), "host/dc.example.test"); err != nil {
		t.Fatal(err)
	}
}

func TestReleaseDuringUseRetainsOperation(t *testing.T) {
	entered, finish := make(chan struct{}), make(chan struct{})
	peer := &fixture{before: func(ctx context.Context, body []byte) {
		if len(body) > 0 && body[0] == 0x6c {
			close(entered)
			select {
			case <-finish:
			case <-ctx.Done():
			}
		}
	}}
	owner, path := fixtureOwner(t, nil, peer)
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer lease.Release()
	done := make(chan error, 1)
	go func() { _, ticketErr := lease.ServiceTicket(t.Context(), "host/dc.example.test"); done <- ticketErr }()
	<-entered
	lease.Release()
	key := writeFixtureKeytab(t, path, "replacement during retained operation")
	// AS reply decryption needs the new key; the old TGS uses its TGT session.
	peer.mu.Lock()
	peer.key = key
	peer.mu.Unlock()
	replacement, err := owner.Acquire(t.Context())
	if err != nil {
		close(finish)
		t.Fatal(err)
	}
	replacement.Release()
	close(finish)
	if err := <-done; err != nil {
		t.Fatal("release/retirement destroyed ongoing operation", err)
	}
	if lease.value.Client.Credentials().UserName() != "" {
		t.Fatal("retired generation retained after last use")
	}
}

func TestCancellationFailureAndShutdown(t *testing.T) {
	peer := &fixture{}
	entered := make(chan struct{})
	owner, _ := fixtureOwner(t, func(options *Options) {
		options.KDCProvider = KDCProviderFunc(func(ctx context.Context, _ string) ([]string, error) {
			close(entered)
			<-ctx.Done()
			return nil, ctx.Err()
		})
	}, peer)
	done := make(chan error, 1)
	go func() { _, err := owner.Acquire(t.Context()); done <- err }()
	<-entered
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal("owner cancellation lost", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	failure := errors.New("synthetic provider failure")
	broken, _ := fixtureOwner(t, func(options *Options) {
		options.KDCProvider = KDCProviderFunc(func(context.Context, string) ([]string, error) { return nil, failure })
	}, &fixture{})
	if _, err := broken.Acquire(t.Context()); !errors.Is(err, failure) {
		t.Fatal("provider failure cause lost", err)
	}
}

func TestFailedAuthenticationRecoveryAndExpiry(t *testing.T) {
	peer := &fixture{}
	owner, _ := fixtureOwner(t, func(options *Options) { options.TTL = time.Second }, peer)
	peer.mu.Lock()
	actual := peer.key
	peer.key = types.EncryptionKey{KeyType: 18, KeyValue: bytes.Repeat([]byte{51}, 32)}
	peer.mu.Unlock()
	if lease, err := owner.Acquire(t.Context()); !errors.Is(err, ErrAuthentication) || lease != nil {
		t.Fatal("failed authentication published a lease")
	}
	peer.mu.Lock()
	peer.key = actual
	peer.mu.Unlock()
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal("failed login poisoned recovery", err)
	}
	defer lease.Release()
	time.Sleep(1100 * time.Millisecond)
	if _, ticketErr := lease.ServiceTicket(t.Context(), "host/dc.example.test"); !errors.Is(ticketErr, ErrExpired) {
		t.Fatal("expired lease usable", ticketErr)
	}
	fresh, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	fresh.Release()
}

func TestServiceTicketAndProviderBounds(t *testing.T) {
	peer := &fixture{}
	owner, _ := fixtureOwner(t, nil, peer)
	lease, err := owner.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	defer lease.Release()
	for index := range 64 {
		if _, err := lease.ServiceTicket(t.Context(), fmt.Sprintf("host/dc%d.example.test", index)); err != nil {
			t.Fatal(index, err)
		}
	}
	if _, err := lease.ServiceTicket(t.Context(), "host/excess.example.test"); !errors.Is(err, ErrCapacity) {
		t.Fatal("ticket capacity not enforced", err)
	}
	for _, values := range [][]string{{}, {"missing-port"}, {"host:0"}, {"host:65536"}, {"host:88/path"}, {"bad host:88"}, make([]string, MaxKDCs+1)} {
		bounded, _ := fixtureOwner(t, func(options *Options) {
			options.KDCProvider = KDCProviderFunc(func(context.Context, string) ([]string, error) { return values, nil })
		}, &fixture{})
		if _, err := bounded.Acquire(t.Context()); err == nil {
			t.Fatal("invalid provider accepted", values)
		}
	}
}
