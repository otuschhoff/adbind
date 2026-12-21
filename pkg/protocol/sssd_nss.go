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

const (
	sssdCmdGetVersion         = 0x001
	sssdCmdGetPWName          = 0x011
	sssdCmdGetPWUID           = 0x012
	sssdCmdSetPWEnt           = 0x013
	sssdCmdGetPWEnt           = 0x014
	sssdCmdEndPWEnt           = 0x015
	sssdCmdGetPWNameEx        = 0x019
	sssdCmdGetPWUIDEx         = 0x01a
	sssdCmdGetGRName          = 0x021
	sssdCmdGetGRGID           = 0x022
	sssdCmdSetGREnt           = 0x023
	sssdCmdGetGREnt           = 0x024
	sssdCmdEndGREnt           = 0x025
	sssdCmdInitGR             = 0x026
	sssdCmdGetGRNameEx        = 0x029
	sssdCmdGetGRGIDEx         = 0x02a
	sssdCmdInitGREx           = 0x02e
	sssdCmdGetHostByName      = 0x051
	sssdCmdGetHostByName2     = 0x052
	sssdCmdGetHostByAddr      = 0x053
	sssdCmdSetHostEnt         = 0x054
	sssdCmdGetHostEnt         = 0x055
	sssdCmdEndHostEnt         = 0x056
	sssdCmdSetNetGREnt        = 0x061
	sssdCmdGetNetGREnt        = 0x062
	sssdCmdEndNetGREnt        = 0x063
	sssdCmdGetNetByName       = 0x071
	sssdCmdGetNetByAddr       = 0x072
	sssdCmdSetNetEnt          = 0x073
	sssdCmdGetNetEnt          = 0x074
	sssdCmdEndNetEnt          = 0x075
	sssdCmdGetServByName      = 0x0a1
	sssdCmdGetServByPort      = 0x0a2
	sssdCmdSetServEnt         = 0x0a3
	sssdCmdGetServEnt         = 0x0a4
	sssdCmdEndServEnt         = 0x0a5
	sssdCmdGetSIDByName       = 0x111
	sssdCmdGetSIDByID         = 0x112
	sssdCmdGetNameBySID       = 0x113
	sssdCmdGetIDBySID         = 0x114
	sssdCmdGetOrigByName      = 0x115
	sssdCmdGetNameByCert      = 0x116
	sssdCmdGetListByCert      = 0x117
	sssdCmdGetSIDByUID        = 0x118
	sssdCmdGetSIDByGID        = 0x119
	sssdCmdGetOrigByUsername  = 0x11a
	sssdCmdGetOrigByGroupname = 0x11b
	sssdCmdGetSIDByUsername   = 0x11c
	sssdCmdGetSIDByGroupname  = 0x11d
	sssdCmdGetSubIDRanges     = 0x130
)

//nolint:gochecknoglobals // Immutable SSSD NSS client profile registry.
var sssdProfiles = [...]SSSDProfile{
	{profileUbuntu2204AMD64, clientABIAMD64, "2.6.3", false, false},
	{profileUbuntu2404AMD64, clientABIAMD64, "2.9.4", true, true},
	{profileDebian12AMD64, clientABIAMD64, "2.8.2", true, false},
	{profileDebian13AMD64, clientABIAMD64, "2.10.1", true, true},
	{profileRocky9AMD64, clientABIAMD64, "2.9.8", true, true},
	{profileLeap16AMD64, clientABIAMD64, "2.10.2", true, true},
	{profileFedora44AMD64, clientABIAMD64, "2.13.1", true, true},
	{profileDebian12I386, clientABII386, "2.8.2", true, false},
}

// SSSDProfiles returns the registered profiles in a caller-owned slice.
func SSSDProfiles() []SSSDProfile {
	profiles := make([]SSSDProfile, len(sssdProfiles))
	copy(profiles, sssdProfiles[:])
	return profiles
}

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

//nolint:gochecknoglobals,gosec // Immutable SSSD NSS wire-command lookup table, not credentials.
var sssdNSSCommandNames = map[uint32]string{
	sssdCmdGetVersion:         "GET_VERSION",
	sssdCmdGetPWName:          CmdNameGetPWName,
	sssdCmdGetPWUID:           CmdNameGetPWUID,
	sssdCmdSetPWEnt:           CmdNameSetPWEnt,
	sssdCmdGetPWEnt:           CmdNameGetPWEnt,
	sssdCmdEndPWEnt:           CmdNameEndPWEnt,
	sssdCmdGetPWNameEx:        "GETPWNAM_EX",
	sssdCmdGetPWUIDEx:         "GETPWUID_EX",
	sssdCmdGetGRName:          CmdNameGetGRName,
	sssdCmdGetGRGID:           CmdNameGetGRGID,
	sssdCmdSetGREnt:           CmdNameSetGREnt,
	sssdCmdGetGREnt:           CmdNameGetGREnt,
	sssdCmdEndGREnt:           CmdNameEndGREnt,
	sssdCmdInitGR:             "INITGR",
	sssdCmdGetGRNameEx:        "GETGRNAM_EX",
	sssdCmdGetGRGIDEx:         "GETGRGID_EX",
	sssdCmdInitGREx:           "INITGR_EX",
	sssdCmdGetHostByName:      "GETHOSTBYNAME",
	sssdCmdGetHostByName2:     "GETHOSTBYNAME2",
	sssdCmdGetHostByAddr:      "GETHOSTBYADDR",
	sssdCmdSetHostEnt:         "SETHOSTENT",
	sssdCmdGetHostEnt:         "GETHOSTENT",
	sssdCmdEndHostEnt:         "ENDHOSTENT",
	sssdCmdSetNetGREnt:        "SETNETGRENT",
	sssdCmdGetNetGREnt:        "GETNETGRENT",
	sssdCmdEndNetGREnt:        "ENDNETGRENT",
	sssdCmdGetNetByName:       "GETNETBYNAME",
	sssdCmdGetNetByAddr:       "GETNETBYADDR",
	sssdCmdSetNetEnt:          "SETNETENT",
	sssdCmdGetNetEnt:          "GETNETENT",
	sssdCmdEndNetEnt:          "ENDNETENT",
	sssdCmdGetServByName:      "GETSERVBYNAME",
	sssdCmdGetServByPort:      "GETSERVBYPORT",
	sssdCmdSetServEnt:         "SETSERVENT",
	sssdCmdGetServEnt:         "GETSERVENT",
	sssdCmdEndServEnt:         "ENDSERVENT",
	sssdCmdGetSIDByName:       "GETSIDBYNAME",
	sssdCmdGetSIDByID:         "GETSIDBYID",
	sssdCmdGetNameBySID:       "GETNAMEBYSID",
	sssdCmdGetIDBySID:         "GETIDBYSID",
	sssdCmdGetOrigByName:      "GETORIGBYNAME",
	sssdCmdGetNameByCert:      "GETNAMEBYCERT",
	sssdCmdGetListByCert:      "GETLISTBYCERT",
	sssdCmdGetSIDByUID:        "GETSIDBYUID",
	sssdCmdGetSIDByGID:        "GETSIDBYGID",
	sssdCmdGetOrigByUsername:  "GETORIGBYUSERNAME",
	sssdCmdGetOrigByGroupname: "GETORIGBYGROUPNAME",
	sssdCmdGetSIDByUsername:   "GETSIDBYUSERNAME",
	sssdCmdGetSIDByGroupname:  "GETSIDBYGROUPNAME",
	sssdCmdGetSubIDRanges:     "GET_SUBID_RANGES",
}

// Command names a wire command if it is defined for the pinned client,
// accounting for version-specific typed idmap commands.
func (p SSSDProfile) Command(raw uint32) (string, bool) {
	if (raw == sssdCmdGetOrigByUsername || raw == sssdCmdGetOrigByGroupname) && !p.typedOrig ||
		(raw == sssdCmdGetSIDByUsername || raw == sssdCmdGetSIDByGroupname) && !p.typedSIDName {
		return "", false
	}
	name, ok := sssdNSSCommandNames[raw]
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
	if reader == nil {
		return nil, errors.New("SSSD reader is nil")
	}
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
