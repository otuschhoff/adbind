// Package netlogon implements optional, bounded, unauthenticated EX Netlogon
// discovery over UDP/389. Its responses are not identity or trust proofs.
// This API is provisional during the pre-release L2 extraction.
package netlogon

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
	"sync"
	"time"

	transportconn "github.com/otuschhoff/adbind/ad/internal/conn"
)

const (
	cldapTimeout      = 5 * time.Second
	cldapPort         = "389"
	maxCLDAPDatagram  = 4096
	maxCLDAPMessageID = 1<<31 - 1
)

//nolint:gochecknoglobals // Shared 4 KiB CLDAP UDP receive buffer pool avoids per-ping heap churn.
var cldapRecvPool = sync.Pool{
	New: func() any {
		buf := make([]byte, maxCLDAPDatagram+1)
		return &buf
	},
}

// Response describes the MS-ADTS NETLOGON_SAM_LOGON_RESPONSE_EX profile.
// ComputerName is the DC's DNS name; DomainName is the NetBIOS domain name.
type Response struct {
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
	DnsDomainName string //nolint:revive // Preserve the published field name.
	ForestName    string
	// Deprecated: EX responses contain a domain GUID, not a DC GUID.
	DcGUID              [16]byte
	DomainGUID          [16]byte
	ServerSite          string
	ClientSite          string
	Flags               uint32
	NetbiosComputerName string
}

// ResultError reports a nonzero LDAP search result without depending on an LDAP
// client library. No partial Netlogon response is returned with this error.
type ResultError struct {
	ResultCode uint16
}

func (err *ResultError) Error() string {
	return fmt.Sprintf("CLDAP search failed (LDAP result %d)", err.ResultCode)
}

// Options selects the UDP source address and optional instance-owned transport
// dependencies. Nil callbacks use the standard resolver and UDP dialer.
// Callbacks must honor their context; a dialed connection is owned by PingContext.
type Options struct {
	ClientAddress string
	LookupHost    func(context.Context, string) ([]string, error)
	DialContext   func(context.Context, string, netip.Addr) (net.Conn, error)
}

// PingContext queries UDP/389 using the EX profile without optional IP or
// closest-site extensions. ClientAddress, when nonempty, must be a local literal IP:
// site selection uses the UDP source address, not an asserted filter value.
// This unauthenticated discovery response is not an identity or trust proof.
func PingContext(ctx context.Context, dcAddr string, options Options) (*Response, error) {
	lookup, dial := options.LookupHost, options.DialContext
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	if dial == nil {
		dial = dialCLDAP
	}
	return cldapPing(ctx, dcAddr, options.ClientAddress, lookup, dial)
}

func dialCLDAP(ctx context.Context, address string, local netip.Addr) (net.Conn, error) {
	dialer := &net.Dialer{}
	if local.IsValid() {
		dialer.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0))
	}
	return dialer.DialContext(ctx, "udp", address) //nolint:wrapcheck // The caller classifies and wraps dial failures.
}

func cldapPing(parent context.Context, dcAddr, clientAddr string,
	lookup func(context.Context, string) ([]string, error),
	dial func(context.Context, string, netip.Addr) (net.Conn, error),
) (*Response, error) {
	if parent == nil {
		return nil, errors.New("CLDAP ping requires context")
	}
	ctx, cancel := context.WithTimeout(parent, cldapTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the exact caller context error.
	}
	local, err := cldapLocalAddress(clientAddr)
	if err != nil {
		return nil, err
	}
	remote, err := cldapRemoteAddress(ctx, dcAddr, lookup)
	if err != nil {
		return nil, err
	}
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, contextErr //nolint:wrapcheck // Preserve cancellation before dispatch.
	}
	id, err := cldapMessageID()
	if err != nil {
		return nil, err
	}
	conn, err := dial(ctx, net.JoinHostPort(remote.String(), cldapPort), local)
	if err != nil {
		return nil, cldapError(ctx, "dial", err)
	}
	if conn == nil {
		return nil, errors.New("CLDAP dialer returned nil connection")
	}
	defer func() { _ = conn.Close() }()
	stop := transportconn.CloseOnCancel(ctx, conn)
	defer stop()
	deadline, _ := ctx.Deadline()
	if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
		return nil, cldapError(ctx, "set deadline", deadlineErr)
	}
	if sendErr := sendCLDAP(ctx, conn, id); sendErr != nil {
		return nil, sendErr
	}
	return receiveCLDAP(ctx, conn, id)
}

func cldapLocalAddress(address string) (netip.Addr, error) {
	if address == "" {
		return netip.Addr{}, nil
	}
	local, err := netip.ParseAddr(address)
	local = local.Unmap()
	if err != nil || !validCLDAPIP(local) {
		return netip.Addr{}, errors.New("CLDAP client address must be a local unicast literal IP")
	}
	return local, nil
}

func cldapRemoteAddress(ctx context.Context, address string, lookup func(context.Context, string) ([]string, error)) (netip.Addr, error) {
	remote, err := netip.ParseAddr(address)
	if err != nil {
		remote, err = resolveCLDAPAddress(ctx, address, lookup)
		if err != nil {
			return netip.Addr{}, err
		}
	}
	remote = remote.Unmap()
	if !validCLDAPIP(remote) {
		return netip.Addr{}, errors.New("CLDAP DC address must be unicast")
	}
	return remote, nil
}

func resolveCLDAPAddress(ctx context.Context, name string, lookup func(context.Context, string) ([]string, error)) (netip.Addr, error) {
	if !validCLDAPHostname(name) {
		return netip.Addr{}, errors.New("CLDAP DC address must be a literal IP or hostname without a port")
	}
	addresses, err := lookup(ctx, name)
	if err != nil {
		return netip.Addr{}, cldapError(ctx, "resolve DC", err)
	}
	if len(addresses) == 0 {
		return netip.Addr{}, errors.New("CLDAP DC resolution returned no addresses")
	}
	remote, err := netip.ParseAddr(addresses[0])
	if err != nil {
		return netip.Addr{}, errors.New("CLDAP DC resolution returned an invalid IP")
	}
	return remote, nil
}

func cldapMessageID() (int64, error) {
	var idBytes [4]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return 0, fmt.Errorf("CLDAP message ID: %w", err)
	}
	id := int64(binary.LittleEndian.Uint32(idBytes[:]) & maxCLDAPMessageID)
	return max(id, 1), nil
}

func sendCLDAP(ctx context.Context, conn net.Conn, id int64) error {
	request := buildNetlogonRequest(id)
	n, err := conn.Write(request)
	if err != nil {
		return cldapError(ctx, "send", err)
	}
	if n != len(request) {
		return fmt.Errorf("CLDAP send: %w", io.ErrShortWrite)
	}
	return nil
}

func borrowCLDAPBuffer() (*[]byte, []byte) {
	bufPtr, ok := cldapRecvPool.Get().(*[]byte)
	if !ok || bufPtr == nil || len(*bufPtr) < maxCLDAPDatagram+1 {
		fresh := make([]byte, maxCLDAPDatagram+1)
		bufPtr = &fresh
	}
	return bufPtr, *bufPtr
}

func receiveCLDAP(ctx context.Context, conn net.Conn, id int64) (*Response, error) {
	response := cldapResponse{id: id}
	bufPtr, buffer := borrowCLDAPBuffer()
	maxRead := 0
	defer func() {
		if maxRead > 0 {
			clear(buffer[:min(maxRead, len(buffer))])
		}
		cldapRecvPool.Put(bufPtr)
	}()
	// AD returns an entry and SearchResultDone, together or in two datagrams.
	// Never retry or accept a partial search as success.
	for range 2 {
		n, err := readCLDAPDatagram(ctx, conn, buffer, &response)
		maxRead = max(maxRead, n)
		if err != nil {
			return nil, err
		}
		if response.complete {
			if err := ctx.Err(); err != nil {
				return nil, err //nolint:wrapcheck // Preserve cancellation even after a complete reply.
			}
			return response.netlogon, nil
		}
	}
	return nil, fmt.Errorf("%w: missing search completion", ErrCLDAPProtocol)
}

func readCLDAPDatagram(ctx context.Context, conn net.Conn, buffer []byte, response *cldapResponse) (int, error) {
	n, err := conn.Read(buffer)
	if errors.Is(err, datagramTooLarge) {
		return n, cldapError(ctx, "receive", fmt.Errorf("%w: oversized datagram: %w", ErrCLDAPProtocol, err))
	}
	if err != nil {
		return n, cldapError(ctx, "receive", err)
	}
	if n <= 0 || n > len(buffer) {
		return n, fmt.Errorf("%w: datagram size outside 1..%d", ErrCLDAPProtocol, maxCLDAPDatagram)
	}
	return n, response.consume(buffer[:n])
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
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if strings.IndexFunc(label, invalidCLDAPHostnameRune) >= 0 {
			return false
		}
	}
	return true
}

func invalidCLDAPHostnameRune(value rune) bool {
	return value != '-' && value != '_' && (value < 'a' || value > 'z') &&
		(value < 'A' || value > 'Z') && (value < '0' || value > '9')
}
