// Package ldapclient provides LDAP client functionality for Active Directory queries.
package ldapclient

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/dns"
)

// CLDAP (Connectionless LDAP) provides UDP-based queries to Active Directory for site detection.
// This implements the NETLOGON response parsing to extract site information from DC pings.

// NetlogonResponse is the parsed response from a CLDAP netlogon ping.
// This response is typically 400-1000 bytes and contains DC information including site name.
type NetlogonResponse struct {
	CommandVersion   uint32
	CommandTokenSize uint32
	Reserved         uint16
	Opcode           uint16
	Result           uint32
	Reserved2        uint16
	MessageType      uint16
	ComputerName     string
	UserName         string
	DomainName       string
	DnsDomainName    string
	ForestName       string
	DcGUID           [16]byte
	DomainGUID       [16]byte
	ServerSite       string
	ClientSite       string
	// Additional fields...
}

// CLDAPPing sends a CLDAP ping request to a Domain Controller and returns the response.
// This is used to detect the client's AD site by querying the DC for site information.
//
// Parameters:
// - dcAddr: IP address or hostname of the Domain Controller (e.g., "192.168.1.10" or "dc.example.com")
// - clientAddr: Local client IP address to include in the ping request (used by DC to determine site)
//
// Returns the parsed NetlogonResponse containing site information.
func CLDAPPing(dcAddr, clientAddr string) (*NetlogonResponse, error) {
	// Resolve DC address if needed
	dcIP := dcAddr
	if !strings.Contains(dcAddr, ":") {
		// dcAddr might be a hostname, resolve it (using cached lookup)
		addrs, err := dns.LookupHostCached(dcAddr)
		if err != nil {
			// If resolution fails, try to use it as an IP
			if net.ParseIP(dcAddr) == nil {
				return nil, fmt.Errorf("failed to resolve DC address %s: %v", dcAddr, err)
			}
			dcIP = dcAddr
		} else if len(addrs) > 0 {
			dcIP = addrs[0]
		}
	}

	// Create CLDAP request (NETLOGON ping)
	request := buildNetlogonRequest(clientAddr)

	// Send CLDAP ping (UDP to port 389)
	conn, err := net.DialUDP("udp", nil, &net.UDPAddr{
		Port: 389,
		IP:   net.ParseIP(dcIP),
	})
	if err != nil {
		return nil, fmt.Errorf("CLDAP dial failed to %s: %v", dcAddr, err)
	}
	defer conn.Close()

	// Set timeout for send/receive
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	// Send request
	if _, err := conn.Write(request); err != nil {
		return nil, fmt.Errorf("CLDAP send failed: %v", err)
	}

	// Receive response
	buffer := make([]byte, 4096)
	n, err := conn.Read(buffer)
	if err != nil {
		return nil, fmt.Errorf("CLDAP receive failed: %v", err)
	}

	// Parse response
	return parseNetlogonResponse(buffer[:n])
}

// buildNetlogonRequest constructs a NETLOGON_SAM_LOGON_REQUEST packet.
// This is a CLDAP request that asks the DC to identify the client's site.
//
// The packet structure (NETLOGON_SAM_LOGON_REQUEST):
// ```
// uint16 RequestFlags
// uint16 Reserved
// uint32 DomainSIDSize (0)
// uint32 ComputerNameSize
// uint32 UserNameSize
// uint32 DnsDomainNameSize (0)
// uint32 DnsComputerNameSize (0)
// uint32 DnsTreeNameSize (0)
// uint32 SitesSize (0)
// uint32 BitFlags
// uint8[4] Version
// uint32 LmToken
// uint32 NtToken
// [ComputerNameSize] ComputerName
// [UserNameSize] UserName
// ```
func buildNetlogonRequest(clientAddr string) []byte {
	// Start with empty names for now
	computerName := ""
	userName := ""

	computerNameSize := len(computerName) + 1
	userNameSize := len(userName) + 1

	buf := new(bytes.Buffer)

	// LDAP request wrapper for NETLOGON
	// This is a simplified CLDAP request

	// Request Flags: 0x00B0 = (NETLOGON_REQUEST_INIT_RESPONSE | NETLOGON_REQUEST_SITE_TARGETED)
	binary.Write(buf, binary.LittleEndian, uint16(0x00B0))

	// Reserved
	binary.Write(buf, binary.LittleEndian, uint16(0))

	// Domain SID Size (0 for simple ping)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// Computer Name Size
	binary.Write(buf, binary.LittleEndian, uint32(computerNameSize))

	// User Name Size
	binary.Write(buf, binary.LittleEndian, uint32(userNameSize))

	// DNS Domain Name Size (0)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// DNS Computer Name Size (0)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// DNS Tree Name Size (0)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// Sites Size (0)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// Bit Flags: 0x000000B0 (INIT_RESPONSE | SITE_TARGETED)
	binary.Write(buf, binary.LittleEndian, uint32(0x000000B0))

	// Version (4 bytes, typically [6, 1, 0, 0] for Windows)
	buf.Write([]byte{6, 1, 0, 0})

	// LM Token (0)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// NT Token (0)
	binary.Write(buf, binary.LittleEndian, uint32(0))

	// Computer Name (null-terminated)
	buf.WriteString(computerName)
	buf.WriteByte(0)

	// User Name (null-terminated)
	buf.WriteString(userName)
	buf.WriteByte(0)

	return buf.Bytes()
}

// parseNetlogonResponse parses a NETLOGON_SAM_LOGON_RESPONSE from a CLDAP ping.
// The response contains DC information including:
// - Server site name
// - Client site name (determined by DC based on client IP or caller ID)
// - Domain GUID
// - DC GUID
// - Forest name
// - And other server capabilities
func parseNetlogonResponse(data []byte) (*NetlogonResponse, error) {
	if len(data) < 2 {
		return nil, fmt.Errorf("response too short")
	}

	resp := &NetlogonResponse{}
	offset := 0

	// Skip LDAP protocol wrapper if present
	// CLDAP responses start with a header, we need to parse it carefully

	// Read 2-byte header (usually 0x1680 for LDAP response)
	if offset+2 <= len(data) && data[offset] == 0x30 {
		// This looks like a BER-encoded response (LDAP protocol)
		// Skip the length field
		offset++
		length := int(data[offset])
		offset++
		if length&0x80 != 0 {
			// Multi-byte length encoding
			numBytes := length & 0x7F
			offset += int(numBytes)
		}
	}

	// Now we should be at the NETLOGON response data
	if offset+4 > len(data) {
		return nil, fmt.Errorf("insufficient data for response header")
	}

	// Parse NETLOGON_SAM_LOGON_RESPONSE structure
	// The exact structure depends on the Windows version, but typically:

	// CommandVersion (4 bytes)
	resp.CommandVersion = binary.LittleEndian.Uint32(data[offset : offset+4])
	offset += 4

	// CommandTokenSize (4 bytes)
	resp.CommandTokenSize = binary.LittleEndian.Uint32(data[offset : offset+4])
	offset += 4

	// Skip Reserved (2 bytes)
	resp.Reserved = binary.LittleEndian.Uint16(data[offset : offset+2])
	offset += 2

	// Opcode (2 bytes)
	resp.Opcode = binary.LittleEndian.Uint16(data[offset : offset+2])
	offset += 2

	// Result (4 bytes) - 0 means success
	resp.Result = binary.LittleEndian.Uint32(data[offset : offset+4])
	offset += 4

	// Skip Reserved2 (2 bytes)
	resp.Reserved2 = binary.LittleEndian.Uint16(data[offset : offset+2])
	offset += 2

	// MessageType (2 bytes)
	resp.MessageType = binary.LittleEndian.Uint16(data[offset : offset+2])
	offset += 2

	// From here, we have variable-length strings. The structure is complex
	// and depends on which fields are present. Parse them carefully.

	// Try to extract strings (common fields in responses)
	// Format is typically: length(2) + string_data

	for offset < len(data) && offset+2 <= len(data) {
		// Read string length
		strLen := int(binary.LittleEndian.Uint16(data[offset : offset+2]))
		offset += 2

		if strLen == 0 {
			break
		}

		if offset+strLen > len(data) {
			break
		}

		// Read string (null-terminated or not)
		str := string(bytes.TrimRight(data[offset:offset+strLen], "\x00"))
		offset += strLen

		// Try to identify which field this is based on content
		// This is a heuristic approach
		if resp.ComputerName == "" && strings.ContainsAny(str, ".-") {
			resp.ComputerName = str
		} else if resp.UserName == "" {
			resp.UserName = str
		} else if resp.DomainName == "" {
			resp.DomainName = str
		} else if resp.DnsDomainName == "" && strings.Contains(str, ".") {
			resp.DnsDomainName = str
		} else if resp.ForestName == "" && strings.Contains(str, ".") {
			resp.ForestName = str
		} else if resp.ServerSite == "" {
			resp.ServerSite = str
		} else if resp.ClientSite == "" {
			resp.ClientSite = str
		}
	}

	return resp, nil
}

// GetClientSiteViaCLDAP detects the client's Active Directory site using CLDAP.
// This queries a Domain Controller using a connectionless UDP ping and extracts
// the client site name from the response.
//
// Parameters:
// - dcAddr: IP address or hostname of a Domain Controller
// - clientAddr: Local client IP address (optional, for more accurate site detection)
//
// Returns the client site name if available.
func (c *ADClient) GetClientSiteViaCLDAP(dcAddr, clientAddr string) (string, error) {
	if dcAddr == "" {
		// If no DC address provided, try to use the one we're connected to
		if c.serverHost == "" {
			return "", fmt.Errorf("no DC address available for CLDAP query")
		}
		dcAddr = c.serverHost
	}

	resp, err := CLDAPPing(dcAddr, clientAddr)
	if err != nil {
		return "", err
	}

	if resp.Result != 0 {
		return "", fmt.Errorf("CLDAP query failed with result code %d", resp.Result)
	}

	if resp.ClientSite == "" {
		return "", fmt.Errorf("client site not available in CLDAP response")
	}

	return resp.ClientSite, nil
}
