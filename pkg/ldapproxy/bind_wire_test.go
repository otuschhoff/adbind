package ldapproxy

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/ldap/v3"
)

func wireBindBackend(t *testing.T, mode string) (*Server, *Backend) {
	t.Helper()
	server := prepare(t, "127.0.0.1", true)
	server.auth = authFixture(t, mode)
	backend, _, options := cachingBackend(t)
	backend.auth = server.auth
	backend.resolveIdentity = func(_ context.Context, name string) (string, string, error) {
		if name == "unknown" {
			return "", "", ldap.NewError(49, errors.New("identity not confirmed"))
		}
		return "canonical-user-sid", "CN=user,DC=example,DC=test", nil
	}
	backend.machine = func() ([]readSession, error) {
		t.Error("authenticated request acquired machine authority")
		return nil, errors.New("must not use machine")
	}
	server.backend, server.cacheOptions = backend, options
	return server, backend
}

func TestLiveWireBindProtectedRaceUserSearchAndFailedRebind(t *testing.T) {
	server, backend := wireBindBackend(t, "race")
	now := time.Now()
	server.auth.now = func() time.Time { return now }
	var submissions, searches atomic.Int32
	var positiveStarted atomic.Int64
	bindReady := make(chan struct{}, 3)
	releaseBinds := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(releaseBinds) })
	var candidates []bindCandidate
	var fixtures []*ldaptest.Server
	for index, delay := range []time.Duration{50 * time.Millisecond, 10 * time.Millisecond, -1} {
		host := []string{"dc1.example.test", "dc2.example.test", "dc3.example.test"}[index]
		dc := ldaptest.Start(nil, t, host, func(packet *ber.Packet) []byte {
			tag := packet.Children[1].Tag
			if tag == ldap.ApplicationSearchRequest {
				searches.Add(1)
				return ldaptest.Search(packet, ldap.NewEntry("CN=user,DC=example,DC=test", map[string][]string{"cn": {"user-visible"}}))
			}
			if tag != ldap.ApplicationBindRequest {
				return nil
			}
			name, password, err := ldaptest.BindPassword(packet)
			if err != nil || name != "CN=user,DC=example,DC=test" || string(password) != "fixture-only-password" {
				t.Error("unexpected credential submission")
			}
			submissions.Add(1)
			bindReady <- struct{}{}
			<-releaseBinds
			if delay < 0 {
				return nil
			}
			if index == 0 {
				positiveStarted.Store(time.Now().UnixNano())
			}
			time.Sleep(delay)
			code := uint16(49)
			if index == 0 {
				code = 0
			}
			return ldaptest.Result(packet, ldap.ApplicationBindResponse, code)
		})
		fixtures = append(fixtures, dc)
		candidates = append(candidates, bindCandidate{dc: host, bind: func(ctx context.Context, identity, dn string, password []byte) (readSession, error) {
			user, err := ldapclient.BindProxyUser(ctx, nil, ldapclient.Config{Server: dc.URL, Trust: dc.Trust, Dialer: dc}, identity, dn, password)
			if err != nil {
				return nil, err
			}
			return user, nil
		}})
	}
	backend.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) { return candidates, 0, nil }
	client := dial(t, fixture(t, server))
	client.SetTimeout(12 * time.Second)
	bound := make(chan error, 1)
	go func() { bound <- client.Bind("user@example.test", "fixture-only-password") }()
	for range len(candidates) {
		select {
		case <-bindReady:
		case err := <-bound:
			t.Fatal("wire Bind completed before all protected candidates were ready", err)
		case <-time.After(5 * time.Second):
			releaseOnce.Do(func() { close(releaseBinds) })
			t.Fatal("protected Bind candidates did not reach their response barrier")
		}
	}
	releaseOnce.Do(func() { close(releaseBinds) })
	if err := <-bound; err != nil {
		t.Fatal("protected successful wire Bind failed", err)
	}
	// All protected candidates crossed the barrier before timing the race.
	start := positiveStarted.Load()
	if start == 0 || time.Since(time.Unix(0, start)) > 250*time.Millisecond {
		t.Fatal("protected positive wire Bind was delayed", time.Since(time.Unix(0, start)))
	}
	waitCache(t, func() bool {
		return backend.AuthSnapshot().Active == 0 && fixtures[1].Active.Load() == 0 && fixtures[2].Active.Load() == 0
	})
	for range 2 {
		result, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn"))
		if err != nil || result.Entries[0].GetAttributeValue("cn") != "user-visible" {
			t.Fatal("winning user connection was not retained", result, err)
		}
	}
	if submissions.Load() != 3 || searches.Load() != 1 || backend.AuthSnapshot().Attempts != 3 {
		t.Fatal("user query/cache resubmitted passwords", submissions.Load(), searches.Load(), backend.AuthSnapshot())
	}
	for _, dc := range fixtures {
		if dc.PlainOperations.Load() != 0 {
			t.Fatal("password/search operation preceded verified TLS")
		}
	}
	assertCode(t, client.Bind("unknown", "fixture-only-password"), 51)
	// Caller burst one rejects this immediate rebind, but still clears identity.
	if _, err := client.Search(search("DC=example,DC=test", "(cn=*)", "cn")); !ldap.IsErrorWithCode(err, 50) {
		t.Fatal("failed rebind retained privileges", err)
	}
	if backend.CacheSnapshot().Storage.Entries != 0 {
		t.Fatal("failed rebind retained cached user data")
	}
	if err := client.UnauthenticatedBind(""); err != nil {
		t.Fatal("explicit anonymous Bind did not restore local policy", err)
	}
}

func TestWireBindAbandonDisconnectAndRebindFenceLateVerdicts(t *testing.T) {
	for _, action := range []string{"abandon", "disconnect", "rebind"} {
		t.Run(action, func(t *testing.T) {
			server, backend := wireBindBackend(t, "single_dc")
			started := make(chan struct{})
			session := &fixtureSession{dc: "dc1", identity: "canonical-user-sid"}
			backend.bindCandidates = func(context.Context, int) ([]bindCandidate, int, error) {
				return []bindCandidate{{dc: "dc1", bind: func(ctx context.Context, _, _ string, _ []byte) (readSession, error) {
					close(started)
					<-ctx.Done()
					return session, nil
				}}}, 0, nil
			}
			raw, err := net.Dial("tcp", strings.TrimPrefix(fixture(t, server), "ldap://"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if closeErr := raw.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
					t.Error(closeErr)
				}
			})
			// Build a simple Bind without relying on a synchronous client API.
			message := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
			message.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(1), ""))
			bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindRequest, nil, "")
			bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(3), ""))
			bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "user", ""))
			bind.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "fixture-only-password", ""))
			message.AppendChild(bind)
			if _, err := raw.Write(message.Bytes()); err != nil {
				t.Fatal(err)
			}
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("Bind did not start")
			}
			switch action {
			case "disconnect":
				if closeErr := raw.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
			case "abandon":
				abandon := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				abandon.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(2), ""))
				abandon.AppendChild(ber.NewInteger(ber.ClassApplication, ber.TypePrimitive, ldap.ApplicationAbandonRequest, int64(1), ""))
				writeWire(t, raw, abandon.Bytes())
			case "rebind":
				message.Children[0].Value = int64(2)
				message.Children[0] = ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(2), "")
				bind.Children[1] = ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "")
				bind.Children[2] = ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "", "")
				// Rebuild parent Data after replacing children.
				rebind := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "")
				rebind.AppendChild(message.Children[0])
				anonymous := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationBindRequest, nil, "")
				for _, field := range bind.Children {
					anonymous.AppendChild(field)
				}
				rebind.AppendChild(anonymous)
				writeWire(t, raw, rebind.Bytes())
				if deadlineErr := raw.SetReadDeadline(time.Now().Add(time.Second)); deadlineErr != nil {
					t.Fatal(deadlineErr)
				}
				response, err := ber.ReadPacket(raw)
				if err != nil || response.Children[0].Value != int64(2) || response.Children[1].Children[0].Value != int64(0) {
					t.Fatal("new Bind did not fence old verdict", response, err)
				}
			}
			waitCache(t, func() bool { return backend.AuthSnapshot().Active == 0 && session.releases.Load() == 1 })
			if action != "disconnect" {
				if deadlineErr := raw.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); deadlineErr != nil {
					t.Fatal(deadlineErr)
				}
				if packet, err := ber.ReadPacket(raw); err == nil {
					t.Fatal("late or duplicate Bind verdict", packet)
				}
			}
		})
	}
}
