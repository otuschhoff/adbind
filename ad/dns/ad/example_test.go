package ad_test

import (
	"context"
	"fmt"
	"net/netip"

	addns "github.com/otuschhoff/adbind/ad/dns/ad"
)

func ExampleNew() {
	client, err := addns.New(addns.Options{
		Domain:             "ad.example",
		Bootstrap:          []netip.AddrPort{netip.MustParseAddrPort("192.0.2.53:53")},
		RecursionProbeZone: "external.example",
	})
	if err != nil {
		panic(err)
	}
	// Construction and closing an unused owner do not contact those addresses.
	fmt.Println(client.Snapshot().ActiveAttempts)
	if err := client.Close(context.Background()); err != nil {
		panic(err)
	}
	// Output: 0
}
