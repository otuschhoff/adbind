package krb5

import (
	"sync"
	"sync/atomic"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/persist"
)

// Owner scopes Kerberos topology, the reusable service, and legacy proxy
// listener state to one application or standalone consumer. Its zero value
// has no discovered routes.
type Owner struct {
	stores      *persist.Owner
	topology    topology
	serviceOnce sync.Once
	service     *Service
	proxies     atomic.Int64
}

// NewOwnerWithPersistence uses the runtime cache for display-only ticket metadata.
func NewOwnerWithPersistence(stores *persist.Owner, resolver *dns.CachingResolver, provider TopologyProvider) *Owner {
	o := &Owner{stores: stores, topology: topology{provider: provider}}
	if resolver != nil {
		o.topology.resolver = resolver
	}
	return o
}

// NewOwner uses provider for KDC routing.
func NewOwner(provider TopologyProvider) *Owner {
	return &Owner{topology: topology{provider: provider}}
}

// Service returns this owner's reusable Kerberos service. The owner of that
// service is responsible for shutting it down when done.
func (o *Owner) Service() *Service {
	o.serviceOnce.Do(func() {
		o.service = newService(o.topology, o.stores)
	})
	return o.service
}
