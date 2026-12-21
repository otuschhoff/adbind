package krb5

import (
	"sync"
	"sync/atomic"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
)

// Owner scopes Kerberos topology, the reusable service, and legacy proxy
// listener state to one application or standalone consumer. Its zero value
// has no discovered routes.
type Owner struct {
	logger *logging.Logger

	stores      *persist.Owner
	topology    topology
	serviceOnce sync.Once
	service     *Service
	proxies     atomic.Int64
}

// NewOwnerWithPersistence uses the runtime cache for display-only ticket metadata.
func NewOwnerWithPersistence(appLogger *logging.Logger, stores *persist.Owner, resolver *dns.CachingResolver, provider TopologyProvider) *Owner {
	o := NewOwner(appLogger, provider)
	o.stores = stores
	if resolver != nil {
		o.topology.resolver = resolver
		if o.topology.guard == nil {
			o.topology.guard = resolver.LoopGuard()
		}
	}
	return o
}

// NewOwner uses provider for KDC routing.
func NewOwner(appLogger *logging.Logger, provider TopologyProvider) *Owner {
	o := &Owner{logger: appLogger, topology: topology{provider: provider}}
	if routing, ok := provider.(interface{ LoopGuard() *netutil.LoopGuard }); ok {
		o.topology.guard = routing.LoopGuard()
	}
	return o
}

// Service returns this owner's reusable Kerberos service. The owner of that
// service is responsible for shutting it down when done.
func (o *Owner) Service() *Service {
	if o == nil {
		return newService(nil, topology{}, nil)
	}
	o.serviceOnce.Do(func() {
		o.service = newService(o.logger, o.topology, o.stores)
	})
	return o.service
}
