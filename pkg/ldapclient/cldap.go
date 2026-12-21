package ldapclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/otuschhoff/adbind/ad/discovery/netlogon"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

// NetlogonResponse describes the MS-ADTS NETLOGON_SAM_LOGON_RESPONSE_EX profile.
// ComputerName is the DC's DNS name; DomainName is the NetBIOS domain name.
type NetlogonResponse = netlogon.Response

var (
	// ErrCLDAPProtocol identifies an invalid CLDAP discovery response.
	ErrCLDAPProtocol = netlogon.ErrCLDAPProtocol
	// ErrCLDAPUnsupported identifies a response outside the supported CLDAP profile.
	ErrCLDAPUnsupported = netlogon.ErrCLDAPUnsupported
)

// CLDAPPing is the bounded compatibility wrapper for CLDAPPingContext.
func CLDAPPing(logger *logging.Logger, dcAddr, clientAddr string) (*NetlogonResponse, error) {
	return CLDAPPingContext(context.Background(), logger, dcAddr, clientAddr)
}

// CLDAPPingContext queries UDP/389 using the EX profile without optional IP or
// closest-site extensions. clientAddr, when nonempty, must be a local literal IP:
// site selection uses the UDP source address, not an asserted filter value.
// This unauthenticated discovery response is not an identity or trust proof.
func CLDAPPingContext(ctx context.Context, logger *logging.Logger, dcAddr, clientAddr string) (*NetlogonResponse, error) {
	return CLDAPPingWithResolver(ctx, logger, dcAddr, clientAddr, nil)
}

// CLDAPPingWithResolver uses the caller's resolver, or standalone OS DNS if nil.
func CLDAPPingWithResolver(ctx context.Context, logger *logging.Logger, dcAddr, clientAddr string, resolver *dns.CachingResolver) (*NetlogonResponse, error) {
	if ctx == nil {
		return nil, errors.New("CLDAP query requires context")
	}
	lookup := func(ctx context.Context, host string) ([]string, error) {
		return dns.LookupHostCachedContext(ctx, logger, host)
	}
	if resolver != nil {
		lookup = func(parent context.Context, host string) ([]string, error) {
			lookupCtx, cancel := context.WithTimeout(parent, dns.LookupTimeout)
			defer cancel()
			addresses, err := resolver.LookupHost(lookupCtx, host)
			if err != nil {
				return addresses, fmt.Errorf("look up cached host: %w", err)
			}
			return addresses, nil
		}
	}
	return cldapPing(ctx, dcAddr, clientAddr, lookup, nil)
}

func cldapPing(ctx context.Context, dcAddr, clientAddr string,
	lookup func(context.Context, string) ([]string, error),
	dial func(context.Context, string, netip.Addr) (net.Conn, error),
) (*NetlogonResponse, error) {
	response, err := netlogon.PingContext(ctx, dcAddr, netlogon.Options{
		ClientAddress: clientAddr, LookupHost: lookup, DialContext: dial,
	})
	if result, ok := errors.AsType[*netlogon.ResultError](err); ok {
		return nil, &ldap.Error{ResultCode: result.ResultCode, Err: errors.New("CLDAP search failed")}
	}
	if err != nil {
		return response, fmt.Errorf("query CLDAP site information: %w", err)
	}
	return response, nil
}

// GetClientSiteViaCLDAP uses the ADClient's context, or a bounded background
// context for older callers. An empty dcAddr selects the connected server.
func (c *ADClient) GetClientSiteViaCLDAP(dcAddr, clientAddr string) (string, error) {
	ctx := context.Background()
	if c != nil && c.ctx != nil {
		ctx = c.ctx
	}
	return c.GetClientSiteViaCLDAPContext(ctx, dcAddr, clientAddr)
}

// GetClientSiteViaCLDAPContext preserves caller cancellation and never returns
// an empty site as a successful detection.
func (c *ADClient) GetClientSiteViaCLDAPContext(ctx context.Context, dcAddr, clientAddr string) (string, error) {
	if c == nil {
		return "", errors.New("CLDAP requires an AD client")
	}
	if ctx == nil {
		return "", errors.New("CLDAP query requires context")
	}
	if dcAddr == "" {
		dcAddr = c.serverHost
	}
	if dcAddr == "" {
		return "", errors.New("no DC address available for CLDAP query")
	}
	response, err := CLDAPPingWithResolver(ctx, c.logger, dcAddr, clientAddr, c.resolver)
	if err != nil {
		return "", err
	}
	return cldapClientSite(response)
}

func cldapClientSite(response *NetlogonResponse) (string, error) {
	if response == nil || response.ClientSite == "" {
		return "", errors.New("client site not available in CLDAP response")
	}
	return response.ClientSite, nil
}
