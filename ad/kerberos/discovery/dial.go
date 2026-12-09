package discovery

import (
	"context"
	"errors"
	"net"
	"strconv"

	locate "github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/internal/endpointdial"
	"github.com/otuschhoff/adbind/ad/internal/kdc"
)

// DialContext uses the locator's addresses, never an ambient DNS resolver.
// Credential owners select this automatically unless given an explicit dialer.
//
//nolint:nonamedreturns // Preserve the frozen public SDK declaration.
func (provider *Provider) DialContext(ctx context.Context, network, address string) (connection net.Conn, resultErr error) {
	if ctx == nil || network != "udp" && network != "tcp" {
		return nil, errors.New("bounded UDP/TCP dial context required")
	}
	snapshot, err := provider.locator.Snapshot(locate.RoleKerberos)
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original snapshot error.
	}
	var addresses []string
	for _, candidate := range snapshot.Candidates {
		if candidate.Address() == address {
			for _, ip := range candidate.Addresses {
				addresses = append(addresses, net.JoinHostPort(ip.String(), strconv.Itoa(int(candidate.Port))))
			}
			break
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("KDC address is not in the locator snapshot")
	}
	return endpointdial.DialObserved(ctx, network, addresses, kdc.DialTimeout, nil, provider.hooks, "kerberos") //nolint:wrapcheck // Preserve socket and cancellation errors for caller classification.
}
