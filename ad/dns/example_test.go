package dns_test

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/otuschhoff/adbind/ad/dns"
)

func ExampleNew() {
	client, err := dns.New(dns.Options{Servers: []netip.AddrPort{
		netip.MustParseAddrPort("192.0.2.53:53"),
	}})
	if err != nil {
		fmt.Println(err)
		return
	}
	// Construction does not contact the configured server.
	fmt.Println(client.Close(context.Background()))
	// Output: <nil>
}
