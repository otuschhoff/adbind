package netlogon

import (
	"context"
	"net"

	"github.com/otuschhoff/adbind/ad/discovery"
)

// NewProbe adapts Netlogon discovery into optional, unauthenticated site hints.
// It copies options by value; callers own the supplied callbacks and must make
// them safe for concurrent calls. Explicit endpoint addresses take precedence
// over LookupHost; otherwise that callback (or the standard resolver) is used.
// Endpoint.Port is ignored: CLDAP always queries UDP/389, not the service port.
// Hints are not identity or trust proofs. Domain is the returned DNS domain;
// callers must validate it against their domain rather than infer an FQDN suffix.
func NewProbe(options Options) discovery.Probe {
	return func(ctx context.Context, endpoint discovery.Endpoint) (discovery.SiteHint, error) {
		pingOptions := options
		if len(endpoint.Addresses) != 0 {
			addresses := make([]string, len(endpoint.Addresses))
			for index, address := range endpoint.Addresses {
				addresses[index] = address.String()
			}
			lookup := pingOptions.LookupHost
			if lookup == nil {
				lookup = net.DefaultResolver.LookupHost
			}
			pingOptions.LookupHost = func(ctx context.Context, host string) ([]string, error) {
				if host == endpoint.FQDN {
					return append([]string(nil), addresses...), nil
				}
				return lookup(ctx, host)
			}
		}
		response, err := PingContext(ctx, endpoint.FQDN, pingOptions)
		if err != nil {
			return discovery.SiteHint{}, err
		}
		return discovery.SiteHint{
			ClientSite: response.ClientSite, ServerSite: response.ServerSite,
			Domain: response.DnsDomainName,
		}, nil
	}
}
