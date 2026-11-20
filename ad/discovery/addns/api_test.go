package addns_test

import (
	"context"
	"net"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/ad/addns"
	dnsdiscovery "github.com/otuschhoff/adbind/ad/discovery/addns"
)

var (
	_ func(*addns.Client) (*dnsdiscovery.Resolver, error)                            = dnsdiscovery.New
	_ func(*addns.Client, dnsdiscovery.CacheOptions) (*dnsdiscovery.Resolver, error) = dnsdiscovery.NewCached
	_ interface {
		LookupHost(context.Context, string) ([]string, error)
		LookupSRV(context.Context, string) (string, []*net.SRV, error)
		Invalidate(string)
		Refresh(context.Context) (addns.TopologyResult, error)
		Close(context.Context) error
	} = (*dnsdiscovery.Resolver)(nil)
)

func TestFrozenDiscoveryAdapterDeclarations(t *testing.T) {
	options := reflect.TypeFor[dnsdiscovery.CacheOptions]()
	if options.NumField() != 2 {
		t.Fatal("discovery cache option inventory changed", options)
	}
	for index, name := range []string{"MaxEntries", "MaxBytes"} {
		field := options.Field(index)
		if field.Name != name || field.Type.Kind() != reflect.Int {
			t.Fatal("discovery cache option declaration changed", field)
		}
	}
	resolver := reflect.TypeFor[*dnsdiscovery.Resolver]()
	if resolver.NumMethod() != 5 {
		t.Fatal("discovery adapter method inventory changed", resolver.NumMethod())
	}
}
