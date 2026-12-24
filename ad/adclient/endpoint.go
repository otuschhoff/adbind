package adclient

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/ad/directory"
	"github.com/otuschhoff/adbind/ad/discovery"
	"github.com/otuschhoff/adbind/ad/internal/dnsname"
	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

var (
	// ErrInvalidEndpoint indicates that an explicit endpoint or its dial addresses are invalid.
	ErrInvalidEndpoint = errors.New("invalid explicit AD endpoint")
	// ErrPinnedFailed indicates that the pinned sequence has failed terminally.
	ErrPinnedFailed = errors.New("pinned AD sequence failed")
	// ErrPinnedOperation indicates that the operation is unsupported on a pinned client.
	ErrPinnedOperation = errors.New("operation is unsupported on a pinned AD client")
)

// Endpoint separates the exact logical TLS/SPN hostname and explicit service
// port from numeric dial hints. It does not prove physical DC identity or grant
// credential permission. Addresses are copied; at most discovery.MaxAddresses
// are allowed. IPv4-mapped addresses are unmapped before validation and
// deduplication; zones on valid IPv6 dial addresses are preserved.
// An empty list requires an explicitly borrowed HostResolver.
type Endpoint struct {
	Hostname  string
	Port      uint16
	Addresses []netip.Addr
}

// Address returns the logical hostname and port, not a numeric dial hint.
func (endpoint Endpoint) Address() string {
	return net.JoinHostPort(endpoint.Hostname, strconv.Itoa(int(endpoint.Port)))
}

// HostResolver must honor cancellation and support concurrent borrowers.
// No ambient resolver is substituted, and the SDK never closes it. Only the
// exact pinned hostname is resolved, after operation authorization, once per
// sequence; its bounded address snapshot is intentionally fixed, not a TTL cache.
type HostResolver interface {
	LookupHost(context.Context, string) ([]string, error)
}

// PinOptions configures a client pinned to one logical endpoint.
type PinOptions struct {
	Endpoint    Endpoint
	Resolver    HostResolver
	ReadProfile *ReadProfile
}

// PinEndpointOptions configures a verified pinned client created by
// [Client.PinEndpoint].
type PinEndpointOptions struct {
	Resolver        HostResolver
	ReadProfile     *ReadProfile
	EnableMutations bool
	ExpectedBaseDN  string
}

// EndpointSource describes how the client obtained its logical endpoint.
type EndpointSource string

const (
	// EndpointDiscovered identifies an endpoint selected through discovery.
	EndpointDiscovered EndpointSource = "discovery"
	// EndpointExplicit identifies an explicitly pinned endpoint.
	EndpointExplicit EndpointSource = "explicit"
)

// ConnectionID identifies an actual elected socket within one Client. It is
// not globally unique or proof of server identity. Revalidate directory
// invocation-ID/USN metadata when it changes, even for the same logical target.
type ConnectionID uint64

// EndpointProvenance is a caller-owned, per-operation routing receipt. Peer is
// the elected connection's observed RemoteAddr; DialAddress is the numeric
// target supplied to the dialer. Neither authenticates physical DC identity.
// On error this is supplementary attempted-routing evidence, not valid data or
// successful authentication. No credentials, filters or answer content appear.
type EndpointProvenance struct {
	Source       EndpointSource
	Endpoint     Endpoint
	DialAddress  string
	Peer         string
	ConnectionID ConnectionID
}

type endpointKey struct{}

// TargetFromContext returns a copied explicit target before broker admission,
// resolution or authenticated network work. Discovery-based admission has no
// selected target yet and returns false. Pinning is not authorization.
func TargetFromContext(ctx context.Context) (Endpoint, bool) {
	if ctx == nil {
		return Endpoint{}, false
	}
	endpoint, ok := ctx.Value(endpointKey{}).(Endpoint)
	endpoint.Addresses = slices.Clone(endpoint.Addresses)
	return endpoint, ok
}

// PinnedEndpoint returns the immutable configured target without I/O, admission
// or lazy resolution. Dynamic resolver answers appear in per-read provenance,
// not in this configuration snapshot.
func (client *Client) PinnedEndpoint() (Endpoint, bool) {
	if client == nil || client.options.Endpoint == nil {
		return Endpoint{}, false
	}
	endpoint := *client.options.Endpoint
	endpoint.Addresses = slices.Clone(endpoint.Addresses)
	return endpoint, true
}

// Pin creates a separate session lane borrowing this client's authentication,
// trust, locator, dialer and hooks. It performs no I/O or automatic authorization.
// Close each pinned client explicitly; SDK-owned parent credentials must outlive
// it. A pinned read never enters discovery routing or changes locator health.
func (client *Client) Pin(pin PinOptions) (*Client, error) {
	if client == nil {
		return nil, ErrClosed
	}
	client.mu.Lock()
	defer client.mu.Unlock()
	if client.closed {
		return nil, ErrClosed
	}
	options := client.options
	options.Endpoint, options.Resolver = &pin.Endpoint, pin.Resolver
	if pin.ReadProfile != nil {
		options.ReadProfile = *pin.ReadProfile
	}
	return New(options)
}

// PinEndpoint creates a pinned client for endpoint (optionally overriding the
// broker Authenticator and enabling mutations via opts.EnableMutations), reads
// RootDSE, and verifies that RootDSE.DNSHostName matches endpoint.Hostname and
// (when opts.ExpectedBaseDN or client BaseDN is set) RootDSE.DefaultNamingContext
// matches that domain DN. On any verification failure or error, the pinned
// client is closed before returning.
func (client *Client) PinEndpoint(
	ctx context.Context,
	endpoint Endpoint,
	auth Authenticator,
	opts PinEndpointOptions,
) (*Client, directory.RootDSEMetadata, error) {
	if client == nil {
		return nil, directory.RootDSEMetadata{}, ErrClosed
	}
	if ctx == nil {
		return nil, directory.RootDSEMetadata{}, errNilOperationContext
	}
	if err := ctx.Err(); err != nil {
		return nil, directory.RootDSEMetadata{}, fmt.Errorf("start pin endpoint: %w", err)
	}
	client.mu.Lock()
	if client.closed {
		client.mu.Unlock()
		return nil, directory.RootDSEMetadata{}, ErrClosed
	}
	options := client.options
	client.mu.Unlock()

	ep := endpoint
	ep.Addresses = slices.Clone(endpoint.Addresses)
	options.Endpoint = &ep
	options.Resolver = opts.Resolver
	options.EnableMutations = opts.EnableMutations
	if opts.ReadProfile != nil {
		options.ReadProfile = *opts.ReadProfile
	}
	if auth != nil {
		options.Authentication = auth
		options.Credentials = nil
	}

	pinned, err := New(options)
	if err != nil {
		return nil, directory.RootDSEMetadata{}, err
	}
	expectedBase := opts.ExpectedBaseDN
	if expectedBase == "" {
		expectedBase = options.BaseDN
	}
	meta, err := verifyPinnedRootDSE(ctx, pinned, ep.Hostname, expectedBase)
	if err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), pinned.ReadProfile().OperationTimeout)
		defer cancel()
		return nil, directory.RootDSEMetadata{}, errors.Join(err, pinned.Close(cleanupCtx))
	}
	return pinned, meta, nil
}

func verifyPinnedRootDSE(ctx context.Context, pinned *Client, expectedHost, expectedBase string) (directory.RootDSEMetadata, error) {
	meta, err := directory.ReadRootDSEQuery(ctx, pinned)
	if err != nil {
		return directory.RootDSEMetadata{}, fmt.Errorf("verify pinned controller RootDSE: %w", err)
	}
	wantHost := strings.TrimSuffix(expectedHost, ".")
	gotHost := strings.TrimSuffix(meta.DNSHostName, ".")
	if gotHost == "" || !strings.EqualFold(gotHost, wantHost) {
		return directory.RootDSEMetadata{}, fmt.Errorf("%w: RootDSE dnsHostName %q does not match pinned endpoint %q", ErrIdentityMismatch, meta.DNSHostName, expectedHost)
	}
	if expectedBase != "" {
		wantDN, wErr := adldap.ParseDN(expectedBase)
		gotDN, gErr := adldap.ParseDN(meta.DefaultNamingContext)
		if wErr != nil || gErr != nil || !wantDN.EqualFold(gotDN) {
			return directory.RootDSEMetadata{}, fmt.Errorf("%w: RootDSE defaultNamingContext %q does not match expected %q", ErrIdentityMismatch, meta.DefaultNamingContext, expectedBase)
		}
	}
	return meta, nil
}

func normalizeEndpoint(endpoint Endpoint, resolver HostResolver) (Endpoint, error) {
	endpoint.Hostname = strings.ToLower(strings.TrimSuffix(endpoint.Hostname, "."))
	_, ipErr := netip.ParseAddr(endpoint.Hostname)
	if !dnsname.Valid(endpoint.Hostname) || ipErr == nil || endpoint.Port == 0 {
		return Endpoint{}, fmt.Errorf("%w: logical DNS hostname and nonzero explicit port required", ErrInvalidEndpoint)
	}
	if len(endpoint.Addresses) == 0 {
		if resolver == nil {
			return Endpoint{}, fmt.Errorf("%w: explicit addresses or HostResolver required", ErrInvalidEndpoint)
		}
		return endpoint, nil
	}
	if resolver != nil {
		return Endpoint{}, fmt.Errorf("%w: select addresses or HostResolver, not both", ErrInvalidEndpoint)
	}
	addresses, err := validateAddresses(endpoint.Addresses)
	endpoint.Addresses = addresses
	return endpoint, err
}

func validateAddresses(input []netip.Addr) ([]netip.Addr, error) {
	if len(input) == 0 || len(input) > discovery.MaxAddresses {
		return nil, fmt.Errorf("%w: require 1..%d numeric addresses", ErrInvalidEndpoint, discovery.MaxAddresses)
	}
	addresses := make([]netip.Addr, 0, len(input))
	for _, address := range input {
		address = address.Unmap()
		if !address.IsValid() || address.WithZone("").IsUnspecified() || address.IsMulticast() {
			return nil, fmt.Errorf("%w: unicast dial addresses required", ErrInvalidEndpoint)
		}
		if !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	return addresses, nil
}

func (client *Client) pinnedCandidate(ctx context.Context) (discovery.Endpoint, error) {
	endpoint := *client.options.Endpoint
	if client.pinnedAddresses == nil {
		addresses := slices.Clone(endpoint.Addresses)
		if len(addresses) == 0 {
			var err error
			addresses, err = client.resolvePinnedAddresses(ctx, endpoint.Hostname)
			if err != nil {
				return discovery.Endpoint{}, err
			}
		}
		client.pinnedAddresses = addresses
	}
	return discovery.Endpoint{
		FQDN: endpoint.Hostname, Port: endpoint.Port,
		Addresses: slices.Clone(client.pinnedAddresses), Role: discovery.RoleLDAP,
	}, nil
}

func (client *Client) resolvePinnedAddresses(ctx context.Context, hostname string) ([]netip.Addr, error) {
	const operation = "ad_pinned_resolve"
	resolveCtx, finish := client.options.Hooks.StartOperation(ctx, operation)
	started := time.Now()
	values, err := client.options.Resolver.LookupHost(resolveCtx, hostname)
	err = errors.Join(err, resolveCtx.Err())
	var addresses []netip.Addr
	if err == nil {
		addresses, err = parsePinnedAddresses(values)
	}
	client.options.Hooks.Completed(resolveCtx, operation, started, err)
	finish(err)
	err = errors.Join(err, resolveCtx.Err())
	if auth, _ := resolveCtx.Value(authenticationKey{}).(*operationAuthentication); auth != nil {
		err = errors.Join(err, auth.err())
	}
	return addresses, err
}

func parsePinnedAddresses(values []string) ([]netip.Addr, error) {
	if len(values) == 0 || len(values) > discovery.MaxAddresses {
		return nil, fmt.Errorf("%w: bounded nonempty resolver answer required", ErrInvalidEndpoint)
	}
	addresses := make([]netip.Addr, 0, len(values))
	for _, value := range values {
		address, err := netip.ParseAddr(value)
		if err != nil {
			return nil, errors.Join(ErrInvalidEndpoint, err)
		}
		addresses = append(addresses, address)
	}
	return validateAddresses(addresses)
}

func (client *Client) provenance(endpoint discovery.Endpoint) EndpointProvenance {
	source := EndpointDiscovered
	if client.options.Endpoint != nil {
		source = EndpointExplicit
	}
	provenance := EndpointProvenance{Source: source, Endpoint: Endpoint{
		Hostname: endpoint.FQDN, Port: endpoint.Port,
		Addresses: slices.Clone(endpoint.Addresses),
	}}
	if client.endpoint.Address() == endpoint.Address() {
		provenance.DialAddress, provenance.Peer, provenance.ConnectionID = client.dialAddress, client.peer, client.connectionID
	}
	return provenance
}

type endpointConnection struct {
	net.Conn
	address string
}
