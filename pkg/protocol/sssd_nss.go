package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// SSSD NSS framing uses a fixed header included in the total packet byte limit.
// SSSDNSSVersion is the wire version, independent of the client release.
const (
	SSSDHeaderSize = 16
	SSSDMaxPacket  = 128 << 10
	SSSDNSSVersion = 1
)

// SSSDProfile identifies an exact frozen NSS/idmap client tuple. These profiles
// are little-endian; they do not inherit winbind's structs or interface versions.
type SSSDProfile struct {
	id           string
	clientABI    string
	version      string
	typedOrig    bool
	typedSIDName bool
}

var sssdProfiles = []SSSDProfile{
	{"ubuntu2204-amd64", "amd64", "2.6.3", false, false},
	{"ubuntu2404-amd64", "amd64", "2.9.4", true, true},
	{"debian12-amd64", "amd64", "2.8.2", true, false},
	{"debian13-amd64", "amd64", "2.10.1", true, true},
	{"rocky9-amd64", "amd64", "2.9.8", true, true},
	{"leap16-amd64", "amd64", "2.10.2", true, true},
	{"fedora44-amd64", "amd64", "2.13.1", true, true},
	{"debian12-i386", "i386", "2.8.2", true, false},
}

// SSSDProfiles returns a copy of the registered NSS/idmap client profiles.
func SSSDProfiles() []SSSDProfile { return append([]SSSDProfile(nil), sssdProfiles...) }

// SSSDProfileByID selects a registered client build by exact ID.
func SSSDProfileByID(id string) (SSSDProfile, error) {
	for _, profile := range sssdProfiles {
		if profile.id == id {
			return profile, nil
		}
	}
	return SSSDProfile{}, fmt.Errorf("unknown SSSD NSS profile %q", id)
}

// ID returns the registry key for the pinned client build.
func (p SSSDProfile) ID() string { return p.id }

// ClientABI returns the client architecture, independent of packet layout.
func (p SSSDProfile) ClientABI() string { return p.clientABI }

// Version returns the pinned SSSD release, not the NSS wire version.
func (p SSSDProfile) Version() string { return p.version }

var sssdCommands = map[uint32]string{
	0x001: "GET_VERSION",
	0x011: "GETPWNAM", 0x012: "GETPWUID", 0x013: "SETPWENT",
	0x014: "GETPWENT", 0x015: "ENDPWENT", 0x019: "GETPWNAM_EX", 0x01a: "GETPWUID_EX",
	0x021: "GETGRNAM", 0x022: "GETGRGID", 0x023: "SETGRENT",
	0x024: "GETGRENT", 0x025: "ENDGRENT", 0x026: "INITGR",
	0x029: "GETGRNAM_EX", 0x02a: "GETGRGID_EX", 0x02e: "INITGR_EX",
	0x051: "GETHOSTBYNAME", 0x052: "GETHOSTBYNAME2", 0x053: "GETHOSTBYADDR",
	0x054: "SETHOSTENT", 0x055: "GETHOSTENT", 0x056: "ENDHOSTENT",
	0x061: "SETNETGRENT", 0x062: "GETNETGRENT", 0x063: "ENDNETGRENT",
	0x071: "GETNETBYNAME", 0x072: "GETNETBYADDR", 0x073: "SETNETENT",
	0x074: "GETNETENT", 0x075: "ENDNETENT",
	0x0a1: "GETSERVBYNAME", 0x0a2: "GETSERVBYPORT", 0x0a3: "SETSERVENT",
	0x0a4: "GETSERVENT", 0x0a5: "ENDSERVENT",
	0x111: "GETSIDBYNAME", 0x112: "GETSIDBYID", 0x113: "GETNAMEBYSID",
	0x114: "GETIDBYSID", 0x115: "GETORIGBYNAME",
	0x116: "GETNAMEBYCERT", 0x117: "GETLISTBYCERT",
	0x118: "GETSIDBYUID", 0x119: "GETSIDBYGID",
	0x11a: "GETORIGBYUSERNAME", 0x11b: "GETORIGBYGROUPNAME",
	0x11c: "GETSIDBYUSERNAME", 0x11d: "GETSIDBYGROUPNAME",
	0x130: "GET_SUBID_RANGES",
}

// Command names a wire command if it is defined for the pinned client,
// accounting for version-specific typed idmap commands.
func (p SSSDProfile) Command(raw uint32) (string, bool) {
	if (raw == 0x11a || raw == 0x11b) && !p.typedOrig ||
		(raw == 0x11c || raw == 0x11d) && !p.typedSIDName {
		return "", false
	}
	name, ok := sssdCommands[raw]
	return name, ok
}

// SSSDRequest holds the wire command and the uninterpreted packet body.
type SSSDRequest struct {
	Command uint32
	Body    []byte
}

// Clear zeroes the body bytes and resets the request. A nil receiver is allowed.
func (r *SSSDRequest) Clear() {
	if r != nil {
		clear(r.Body)
		*r = SSSDRequest{}
	}
}

// ReadRequest reads one bounded little-endian packet for a registered profile.
// It requires zero reserved header fields and leaves command validation to the caller.
func (p SSSDProfile) ReadRequest(reader io.Reader) (*SSSDRequest, error) {
	registered, err := SSSDProfileByID(p.id)
	if err != nil || registered != p {
		return nil, errors.New("invalid SSSD NSS profile")
	}
	var header [SSSDHeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		switch err {
		case io.EOF:
			return nil, io.EOF
		case io.ErrUnexpectedEOF:
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, fmt.Errorf("read SSSD request header: %w", err)
		}
	}
	length := binary.LittleEndian.Uint32(header[:])
	if length < SSSDHeaderSize || length > SSSDMaxPacket {
		return nil, errors.New("SSSD packet length is outside the bounded profile")
	}
	if binary.LittleEndian.Uint32(header[8:]) != 0 || binary.LittleEndian.Uint32(header[12:]) != 0 {
		return nil, errors.New("SSSD request reserved fields must be zero")
	}
	request := &SSSDRequest{
		Command: binary.LittleEndian.Uint32(header[4:]),
		Body:    make([]byte, int(length)-SSSDHeaderSize),
	}
	if _, err := io.ReadFull(reader, request.Body); err != nil {
		request.Clear()
		return nil, fmt.Errorf("SSSD request body: %w", err)
	}
	return request, nil
}

// MarshalSSSDResponse encodes the supplied command and status in a bounded
// little-endian packet. A nonzero status requires an empty body.
func MarshalSSSDResponse(command, status uint32, body []byte) ([]byte, error) {
	bodySize := len(body)
	if bodySize > SSSDMaxPacket-SSSDHeaderSize {
		return nil, errors.New("SSSD response exceeds packet limit")
	}
	if status != 0 && len(body) != 0 {
		return nil, errors.New("SSSD error response must not contain data")
	}
	response := make([]byte, SSSDHeaderSize+bodySize)
	binary.LittleEndian.PutUint32(response, SSSDHeaderSize+uint32(bodySize))
	binary.LittleEndian.PutUint32(response[4:], command)
	binary.LittleEndian.PutUint32(response[8:], status)
	copy(response[SSSDHeaderSize:], body)
	return response, nil
}
