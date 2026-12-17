package adclient

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/kerberos"
	"github.com/otuschhoff/adbind/ad/observe"
)

type refusingResolver struct {
	calls atomic.Int32
	cause error
}

func (resolver *refusingResolver) LookupSRV(context.Context, string) (string, []*net.SRV, error) {
	resolver.calls.Add(1)
	return "", nil, resolver.cause
}

func (resolver *refusingResolver) LookupHost(context.Context, string) ([]string, error) {
	return nil, resolver.cause
}

func borrowedOptions(t *testing.T) (Options, *refusingResolver) {
	t.Helper()
	resolver := &refusingResolver{cause: errors.New("synthetic DNS outage")}
	locator, err := discovery.New(discovery.Options{Domain: "example.test", Resolver: resolver})
	if err != nil {
		t.Fatal(err)
	}
	credentials, err := kerberos.New(kerberos.Options{
		Keytab: filepath.Join(t.TempDir(), "missing.keytab"), Principal: "mailer@EXAMPLE.TEST",
		KDCProvider: kerberos.KDCProviderFunc(func(context.Context, string) ([]string, error) {
			t.Error("unexpected KDC access")
			return nil, errors.New("unused")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if err := errors.Join(credentials.Close(ctx), locator.Close(ctx)); err != nil {
			t.Error(err)
		}
	})
	return Options{Locator: locator, Credentials: credentials, Realm: "EXAMPLE.TEST", Protection: "gss_seal"}, resolver
}

func TestConstructorsAreNoIOAndRejectInvalidOptions(t *testing.T) {
	options, resolver := borrowedOptions(t)
	for _, invalid := range []Options{{}, {Locator: options.Locator}, {Credentials: options.Credentials}, {
		Locator: options.Locator, Credentials: options.Credentials, Realm: "BAD REALM", Protection: "gss_seal",
	}, {
		Locator: options.Locator, Credentials: options.Credentials, Realm: options.Realm, Protection: "tls",
	}, {
		Locator: options.Locator, Credentials: options.Credentials, Realm: options.Realm, Protection: "tls_gss_seal",
	}, {
		Locator: options.Locator, Credentials: options.Credentials, Realm: options.Realm, Protection: "gss_seal", BaseDN: "invalidDN",
	}} {
		if owner, err := New(invalid); owner != nil || err == nil {
			t.Fatal("invalid options accepted", invalid)
		}
	}
	owner, newErr := New(options)
	if newErr != nil {
		t.Fatal(newErr)
	}
	if resolver.calls.Load() != 0 {
		t.Fatal("constructor performed discovery")
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.FindUnique(t.Context(), directory.Selector{}, nil); !errors.Is(err, ErrClosed) {
		t.Fatal(err)
	}
	if _, err := options.Locator.Locate(t.Context(), discovery.Request{}); errors.Is(err, discovery.ErrClosed) || !errors.Is(err, resolver.cause) {
		t.Fatal("borrowed locator closed", err)
	}
	if _, err := options.Credentials.Acquire(t.Context()); errors.Is(err, kerberos.ErrClosed) || err == nil {
		t.Fatal("borrowed credentials closed", err)
	}
	owned, keytabErr := NewKeytab(KeytabOptions{
		Discovery: DiscoveryOptions{Domain: "example.test", Resolver: resolver},
		Realm:     options.Realm, Principal: "mailer@EXAMPLE.TEST", Keytab: filepath.Join(t.TempDir(), "missing.keytab"), Protection: "gss_seal",
	})
	if keytabErr != nil {
		t.Fatal("owned constructor read missing keytab", keytabErr)
	}
	if err := owned.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := owned.options.Credentials.Acquire(t.Context()); !errors.Is(err, kerberos.ErrClosed) {
		t.Fatal("owned credentials not closed", err)
	}
	if _, err := owned.options.Locator.Locate(t.Context(), discovery.Request{}); !errors.Is(err, discovery.ErrClosed) {
		t.Fatal("owned locator not closed", err)
	}
}

func TestOutageCancellationAndDiagnosticDrainAreExplicit(t *testing.T) {
	options, resolver := borrowedOptions(t)
	entered, release := make(chan struct{}), make(chan struct{})
	options.Hooks = observe.Hooks{Observe: func(_ context.Context, event observe.Event) {
		if event.Operation != "ad_find_unique" || event.Outcome != observe.Failed {
			t.Error(event)
		}
		close(entered)
		<-release
	}}
	owner, newErr := New(options)
	if newErr != nil {
		t.Fatal(newErr)
	}
	done := make(chan error, 1)
	go func() { _, err := owner.FindUnique(t.Context(), directory.Selector{}, nil); done <- err }()
	select {
	case <-entered:
	case err := <-done:
		t.Fatal("diagnostics not called", err)
	}
	cleanup, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	closeErr := owner.Close(cleanup)
	close(release)
	if !errors.Is(closeErr, context.DeadlineExceeded) {
		t.Fatal("incomplete drain hidden", closeErr)
	}
	if err := <-done; !errors.Is(err, resolver.cause) || errors.Is(err, directory.ErrNotFound) {
		t.Fatal("outage became not-found", err)
	}
	if err := owner.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	var missing context.Context
	if _, err := owner.FindUnique(missing, directory.Selector{}, nil); err == nil {
		t.Fatal("nil context accepted")
	}
	if err := owner.Close(missing); err == nil {
		t.Fatal("nil cleanup accepted")
	}
}

func TestOwnedConstructorFailureRollsBackNoWork(t *testing.T) {
	missingKeytab := filepath.Join(t.TempDir(), "missing.keytab")
	for _, options := range []KeytabOptions{
		{},
		{Discovery: DiscoveryOptions{Domain: "example.test", DNSServers: []string{"127.0.0.1:53"}}},
		{Discovery: DiscoveryOptions{Domain: "example.test", DNSServers: []string{"127.0.0.1:53"}}, Realm: "EXAMPLE.TEST", Principal: "bad@OTHER.TEST", Keytab: missingKeytab, Protection: "gss_seal"},
		{Discovery: DiscoveryOptions{Domain: "example.test", DNSServers: []string{"127.0.0.1:53"}}, Realm: "EXAMPLE.TEST", Principal: "good@EXAMPLE.TEST", Keytab: missingKeytab, Protection: "tls"},
	} {
		if owner, err := NewKeytab(options); owner != nil || err == nil {
			t.Fatal("invalid owned options accepted")
		}
	}
	if _, err := NewKeytab(KeytabOptions{
		Discovery:  DiscoveryOptions{Domain: "example.test", DNSServers: []string{"127.0.0.1:53"}},
		Realm:      "EXAMPLE.TEST",
		Principal:  "good@EXAMPLE.TEST",
		Keytab:     missingKeytab,
		Protection: "tls",
	}); !errors.Is(err, ErrTrustRequired) {
		t.Fatalf("expected ErrTrustRequired when tls has no Trust, got %v", err)
	}
}
