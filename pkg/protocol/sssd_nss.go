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

// SSSDProfiles returns the registered profiles in a caller-owned slice.
func SSSDProfiles() []SSSDProfile {
	return []SSSDProfile{
		{"ubuntu2204-amd64", "amd64", "2.6.3", false, false},
		{"ubuntu2404-amd64", "amd64", "2.9.4", true, true},
		{"debian12-amd64", "amd64", "2.8.2", true, false},
		{"debian13-amd64", "amd64", "2.10.1", true, true},
		{"rocky9-amd64", "amd64", "2.9.8", true, true},
		{"leap16-amd64", "amd64", "2.10.2", true, true},
		{"fedora44-amd64", "amd64", "2.13.1", true, true},
		{"debian12-i386", "i386", "2.8.2", true, false},
	}
}

// SSSDProfileByID selects a registered client build by exact ID.
func SSSDProfileByID(id string) (SSSDProfile, error) {
	for _, profile := range SSSDProfiles() {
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

// Command names a wire command if it is defined for the pinned client,
// accounting for version-specific typed idmap commands.
func (p SSSDProfile) Command(raw uint32) (string, bool) {
	if (raw == 0x11a || raw == 0x11b) && !p.typedOrig ||
		(raw == 0x11c || raw == 0x11d) && !p.typedSIDName {
		return "", false
	}
	switch raw {
	case 0x001:
		return "GET_VERSION", true
	case 0x011:
		return "GETPWNAM", true
	case 0x012:
		return "GETPWUID", true
	case 0x013:
		return "SETPWENT", true
	case 0x014:
		return "GETPWENT", true
	case 0x015:
		return "ENDPWENT", true
	case 0x019:
		return "GETPWNAM_EX", true
	case 0x01a:
		return "GETPWUID_EX", true
	case 0x021:
		return "GETGRNAM", true
	case 0x022:
		return "GETGRGID", true
	case 0x023:
		return "SETGRENT", true
	case 0x024:
		return "GETGRENT", true
	case 0x025:
		return "ENDGRENT", true
	case 0x026:
		return "INITGR", true
	case 0x029:
		return "GETGRNAM_EX", true
	case 0x02a:
		return "GETGRGID_EX", true
	case 0x02e:
		return "INITGR_EX", true
	case 0x051:
		return "GETHOSTBYNAME", true
	case 0x052:
		return "GETHOSTBYNAME2", true
	case 0x053:
		return "GETHOSTBYADDR", true
	case 0x054:
		return "SETHOSTENT", true
	case 0x055:
		return "GETHOSTENT", true
	case 0x056:
		return "ENDHOSTENT", true
	case 0x061:
		return "SETNETGRENT", true
	case 0x062:
		return "GETNETGRENT", true
	case 0x063:
		return "ENDNETGRENT", true
	case 0x071:
		return "GETNETBYNAME", true
	case 0x072:
		return "GETNETBYADDR", true
	case 0x073:
		return "SETNETENT", true
	case 0x074:
		return "GETNETENT", true
	case 0x075:
		return "ENDNETENT", true
	case 0x0a1:
		return "GETSERVBYNAME", true
	case 0x0a2:
		return "GETSERVBYPORT", true
	case 0x0a3:
		return "SETSERVENT", true
	case 0x0a4:
		return "GETSERVENT", true
	case 0x0a5:
		return "ENDSERVENT", true
	case 0x111:
		return "GETSIDBYNAME", true
	case 0x112:
		return "GETSIDBYID", true
	case 0x113:
		return "GETNAMEBYSID", true
	case 0x114:
		return "GETIDBYSID", true
	case 0x115:
		return "GETORIGBYNAME", true
	case 0x116:
		return "GETNAMEBYCERT", true
	case 0x117:
		return "GETLISTBYCERT", true
	case 0x118:
		return "GETSIDBYUID", true
	case 0x119:
		return "GETSIDBYGID", true
	case 0x11a:
		return "GETORIGBYUSERNAME", true
	case 0x11b:
		return "GETORIGBYGROUPNAME", true
	case 0x11c:
		return "GETSIDBYUSERNAME", true
	case 0x11d:
		return "GETSIDBYGROUPNAME", true
	case 0x130:
		return "GET_SUBID_RANGES", true
	default:
		return "", false
	}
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
