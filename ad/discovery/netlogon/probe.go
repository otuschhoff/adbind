package netlogon

import (
	"context"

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
		target := endpoint.FQDN
		if len(endpoint.Addresses) != 0 {
			target = endpoint.Addresses[0].String()
			for _, address := range endpoint.Addresses {
				if unmapped := address.Unmap(); validCLDAPIP(unmapped) {
					target = unmapped.String()
					break
				}
			}
		}
		response, err := PingContext(ctx, target, options)
		if err != nil {
			return discovery.SiteHint{}, err
		}
		return discovery.SiteHint{
			ClientSite: response.ClientSite, ServerSite: response.ServerSite,
			Domain: response.DnsDomainName,
		}, nil
	}
}
