package discovery

import (
	"context"
	"net"
	"strconv"
	"testing"

	locate "github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v9/iana/errorcode"
	"github.com/otuschhoff/gokrb5/v9/messages"
)

type resolver struct {
	port     uint16
	loopback bool
}

func (resolver resolver) LookupSRV(context.Context, string) (string, []*net.SRV, error) {
	port := resolver.port
	if port == 0 {
		port = 1088
	}
	return "", []*net.SRV{{Target: "dc.example.test.", Port: port}}, nil
}

func (resolver resolver) LookupHost(context.Context, string) ([]string, error) {
	if resolver.loopback {
		return []string{"127.0.0.1"}, nil
	}
	return []string{"192.0.2.10", "2001:db8::10"}, nil
}

func TestDialUsesOwnedAddressesWithoutAmbientDNS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := listener.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	number, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	locator, err := locate.New(locate.Options{Domain: "example.test", Resolver: resolver{port: uint16(number), loopback: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := locator.Close(t.Context()); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	provider, err := New(locator, "EXAMPLE.TEST", observe.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	addresses, err := provider.KDCs(t.Context(), "EXAMPLE.TEST")
	if err != nil {
		t.Fatal(err)
	}
	if len(addresses) != 1 {
		t.Fatalf("got %d KDC addresses, want 1", len(addresses))
	}
	connection, err := provider.DialContext(t.Context(), "tcp", addresses[0])
	if err != nil {
		t.Fatal("configured .test address was replaced by ambient DNS", err)
	}
	if err := connection.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DialContext(t.Context(), "tcp", "unknown.example.test:88"); err == nil {
		t.Fatal("unknown route accepted")
	}
}

func TestBorrowedLocatorProvider(t *testing.T) {
	locator, err := locate.New(locate.Options{Domain: "example.test", Resolver: resolver{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := locator.Close(t.Context()); closeErr != nil {
			t.Error(closeErr)
		}
	})
	provider, err := New(locator, "EXAMPLE.TEST", observe.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	if _, lookupErr := provider.KDCs(t.Context(), "OTHER.TEST"); lookupErr == nil {
		t.Fatal("foreign realm accepted")
	}
	addresses, err := provider.KDCs(t.Context(), "EXAMPLE.TEST")
	if err != nil || len(addresses) != 1 || addresses[0] != "dc.example.test:1088" {
		t.Fatal("SRV port lost", addresses, err)
	}
	complete, admitted := provider.BeginAttempt("EXAMPLE.TEST", addresses[0])
	if !admitted {
		t.Fatal("known candidate not admitted")
	}
	complete(messages.KRBError{ErrorCode: errorcode.KDC_ERR_SVC_UNAVAILABLE})
	if _, admitted := provider.BeginAttempt("EXAMPLE.TEST", addresses[0]); admitted {
		t.Fatal("failed endpoint ignored backoff")
	}
	if _, admitted := provider.BeginAttempt("OTHER.TEST", addresses[0]); admitted {
		t.Fatal("foreign health attempt admitted")
	}
	if _, admitted := provider.BeginAttempt("EXAMPLE.TEST", "unknown:88"); admitted {
		t.Fatal("unknown health attempt admitted")
	}
	if _, err := locator.Snapshot(locate.RoleKerberos); err != nil {
		t.Fatal("adapter closed its borrowed locator", err)
	}
	if err := locator.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, lookupErr := provider.KDCs(t.Context(), "EXAMPLE.TEST"); lookupErr != locate.ErrClosed { //nolint:errorlint // Require exact error identity, not just a match through wrapping.
		t.Fatal("KDC lookup did not preserve the locator close error", lookupErr)
	}
}
