package ldapclient

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/netutil"
)

const (
	cldapTimeout      = 5 * time.Second
	maxCLDAPDatagram  = 4096
	maxCLDAPMessageID = 1<<31 - 1
)

// NetlogonResponse describes the MS-ADTS NETLOGON_SAM_LOGON_RESPONSE_EX profile.
// ComputerName is the DC's DNS name; DomainName is the NetBIOS domain name.
type NetlogonResponse struct {
	// CommandVersion is the returned NtVersion bitmap, not a leading wire field.
	CommandVersion uint32
	// Deprecated: these historical guessed fields are not present in EX responses.
	CommandTokenSize uint32
	Reserved         uint16
	Opcode           uint16
	// Result is zero on parsed responses; wire/search failures return errors.
	Result uint32
	// Deprecated: these historical guessed fields are not present in EX responses.
	Reserved2     uint16
	MessageType   uint16
	ComputerName  string
	UserName      string
	DomainName    string
	DnsDomainName string
	ForestName    string
	// Deprecated: EX responses contain a domain GUID, not a DC GUID.
	DcGUID              [16]byte
	DomainGUID          [16]byte
	ServerSite          string
	ClientSite          string
	Flags               uint32
	NetbiosComputerName string
}

// CLDAPPing is the bounded compatibility wrapper for CLDAPPingContext.
func CLDAPPing(dcAddr, clientAddr string) (*NetlogonResponse, error) {
	return CLDAPPingContext(context.Background(), dcAddr, clientAddr)
}

// CLDAPPingContext queries UDP/389 using the EX profile without optional IP or
// closest-site extensions. clientAddr, when nonempty, must be a local literal IP:
// site selection uses the UDP source address, not an asserted filter value.
// This unauthenticated discovery response is not an identity or trust proof.
func CLDAPPingContext(ctx context.Context, dcAddr, clientAddr string) (*NetlogonResponse, error) {
	return cldapPing(ctx, dcAddr, clientAddr, dns.LookupHostCachedContext, dialCLDAP)
}

func dialCLDAP(ctx context.Context, address string, local netip.Addr) (net.Conn, error) {
	dialer := &net.Dialer{}
	if local.IsValid() {
		dialer.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
	}
	return dialer.DialContext(ctx, "udp", address)
}

func cldapPing(parent context.Context, dcAddr, clientAddr string,
	lookup func(context.Context, string) ([]string, error),
	dial func(context.Context, string, netip.Addr) (net.Conn, error),
) (*NetlogonResponse, error) {
	ctx, cancel := context.WithTimeout(parent, cldapTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var local netip.Addr
	if clientAddr != "" {
		var err error
		local, err = netip.ParseAddr(clientAddr)
		local = local.Unmap()
		if err != nil || !validCLDAPIP(local) {
			return nil, errors.New("CLDAP client address must be a local unicast literal IP")
		}
	}
	remote, err := netip.ParseAddr(dcAddr)
	if err != nil {
		if !validCLDAPHostname(dcAddr) {
			return nil, errors.New("CLDAP DC address must be a literal IP or hostname without a port")
		}
		addresses, err := lookup(ctx, dcAddr)
		if err != nil {
			return nil, cldapError(ctx, "resolve DC", err)
		}
		if len(addresses) == 0 {
			return nil, errors.New("CLDAP DC resolution returned no addresses")
		}
		remote, err = netip.ParseAddr(addresses[0])
		if err != nil {
			return nil, errors.New("CLDAP DC resolution returned an invalid IP")
		}
	}
	remote = remote.Unmap()
	if !validCLDAPIP(remote) {
		return nil, errors.New("CLDAP DC address must be unicast")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var idBytes [4]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return nil, fmt.Errorf("CLDAP message ID: %w", err)
	}
	id := int64(binary.LittleEndian.Uint32(idBytes[:]) & maxCLDAPMessageID)
	if id == 0 {
		id = 1
	}
	conn, err := dial(ctx, net.JoinHostPort(remote.String(), "389"), local)
	if err != nil {
		return nil, cldapError(ctx, "dial", err)
	}
	defer conn.Close()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, cldapError(ctx, "set deadline", err)
	}
	request := buildNetlogonRequest(id)
	n, err := conn.Write(request)
	if err != nil {
		return nil, cldapError(ctx, "send", err)
	}
	if n != len(request) {
		return nil, fmt.Errorf("CLDAP send: %w", io.ErrShortWrite)
	}
	response := cldapResponse{id: id}
	buffer := make([]byte, maxCLDAPDatagram+1)
	// AD returns an entry and SearchResultDone, together or in two datagrams.
	// Never retry or accept a partial search as success.
	for range 2 {
		n, err := conn.Read(buffer)
		if err != nil {
			return nil, cldapError(ctx, "receive", err)
		}
		if err := response.consume(buffer[:n]); err != nil {
			return nil, err
		}
		if response.complete {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			return response.netlogon, nil
		}
	}
	return nil, fmt.Errorf("%w: missing search completion", ErrCLDAPProtocol)
}

func cldapError(ctx context.Context, stage string, err error) error {
	if ctx.Err() != nil {
		err = errors.Join(ctx.Err(), err)
	} else {
		var timeout net.Error
		if errors.As(err, &timeout) && timeout.Timeout() {
			err = errors.Join(context.DeadlineExceeded, err)
		}
	}
	return fmt.Errorf("CLDAP %s: %w", stage, err)
}

func validCLDAPIP(address netip.Addr) bool {
	return address.IsGlobalUnicast() || address.IsLoopback() || address.IsLinkLocalUnicast()
}

func validCLDAPHostname(host string) bool {
	host = strings.TrimSuffix(host, ".")
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, value := range label {
			if value != '-' && value != '_' && (value < 'a' || value > 'z') &&
				(value < 'A' || value > 'Z') && (value < '0' || value > '9') {
				return false
			}
		}
	}
	return true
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
	if dcAddr == "" {
		dcAddr = c.serverHost
	}
	if dcAddr == "" {
		return "", errors.New("no DC address available for CLDAP query")
	}
	response, err := CLDAPPingContext(ctx, dcAddr, clientAddr)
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
