package discovery_test

import (
	"context"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/ad/discovery"
)

func ExampleNew() {
	locator, err := discovery.New(discovery.Options{
		Domain: "example.test", DNSServers: []string{"127.0.0.1:5353"},
	})
	if err != nil {
		fmt.Println(err)
		return
	}
	// Construction does not contact the configured DNS server.
	cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	fmt.Println(locator.Close(cleanup))
	// Output: <nil>
}
