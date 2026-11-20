package discovery

import (
	"context"
	"testing"

	"github.com/otuschhoff/adbind/ad/observe"
)

func TestOwnedDiscoveryDNSExchangesAreAttributedWithoutCacheReplay(t *testing.T) {
	dial, calls := fixtureDNSDial(t, "example.test", [4]byte{192, 0, 2, 1})
	var events []observe.ExchangeEvent
	locator := fixtureLocator(t, Options{
		Domain: "example.test", DNSServers: []string{"192.0.2.54"},
		FallbackDNSServers: []string{"192.0.2.53"}, DialContext: dial,
		Hooks: observe.Hooks{Exchange: func(_ context.Context, event observe.ExchangeEvent) { events = append(events, event) }},
	})
	for range 2 {
		if _, err := locator.Locate(t.Context(), Request{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(events) != 3 || calls.Load() != 3 {
		t.Fatal("legacy discovery cache invented DNS exchanges", events, calls.Load())
	}
	for _, event := range events {
		if event.Protocol != "dns" || event.Server != "192.0.2.53:53" || event.Address != "pipe" ||
			event.Transport != "udp" || event.Outcome != observe.Success {
			t.Fatal("legacy fallback DNS responder was not identified", event)
		}
	}
}
