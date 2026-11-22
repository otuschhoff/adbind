package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// NSLCDVersion selects the accepted nss-pam-ldapd wire format. The remaining
// constants define framing bounds and result and netgroup markers.
const (
	NSLCDVersion        = 2
	NSLCDHeaderSize     = 8
	NSLCDMaxString      = 1024
	NSLCDMaxResponse    = (512 << 10) + NSLCDHeaderSize + 4
	NSLCDResultBegin    = 1
	NSLCDResultEnd      = 2
	NSLCDNetgroupTriple = 2
	NSLCDNetgroupEnd    = 3
)

// NSLCDProfile pins the original nss-pam-ldapd client, not PADL libnss-ldap.
// This subset uses network byte order on both ELF32 and ELF64 clients.
type NSLCDProfile struct {
	id, clientABI, version string
}

var nslcdProfiles = []NSLCDProfile{
	{"ubuntu2204-amd64", "amd64", "0.9.12-2"},
	{"ubuntu2404-amd64", "amd64", "0.9.12-4build1"},
	{"debian12-amd64", "amd64", "0.9.12-4"},
	{"debian13-amd64", "amd64", "0.9.13-1"},
	{"debian12-i386", "i386", "0.9.12-4"},
}

// NSLCDProfiles returns a copy of the registered nss-pam-ldapd client profiles.
func NSLCDProfiles() []NSLCDProfile { return append([]NSLCDProfile(nil), nslcdProfiles...) }

// NSLCDProfileByID selects a registered client build by exact ID.
func NSLCDProfileByID(id string) (NSLCDProfile, error) {
	for _, profile := range nslcdProfiles {
		if profile.id == id {
			return profile, nil
		}
	}
	return NSLCDProfile{}, fmt.Errorf("unknown nslcd profile %q", id)
}

// ID returns the registry key for the pinned client build.
func (p NSLCDProfile) ID() string { return p.id }

// ClientABI returns the client architecture, independent of wire byte order.
func (p NSLCDProfile) ClientABI() string { return p.clientABI }

// Version returns the pinned nss-pam-ldapd package version, not the wire version.
func (p NSLCDProfile) Version() string { return p.version }

var nslcdCommands = map[uint32]string{
	0x00080001: "PASSWD_BYNAME", 0x00080002: "PASSWD_BYUID", 0x00080008: "PASSWD_ALL",
	0x00040001: "GROUP_BYNAME", 0x00040002: "GROUP_BYGID", 0x00040006: "GROUP_BYMEMBER", 0x00040008: "GROUP_ALL",
	0x00050001: "HOST_BYNAME", 0x00050002: "HOST_BYADDR", 0x00050008: "HOST_ALL",
	0x00070001: "NETWORK_BYNAME", 0x00070002: "NETWORK_BYADDR", 0x00070008: "NETWORK_ALL",
	0x000b0001: "SERVICE_BYNAME", 0x000b0002: "SERVICE_BYNUMBER", 0x000b0008: "SERVICE_ALL",
	0x00060001: "NETGROUP_BYNAME",
}

// Command maps an action code to a name in the implemented NSS query subset.
func (p NSLCDProfile) Command(action uint32) (string, bool) {
	name, ok := nslcdCommands[action]
	return name, ok
}

// Commands returns the names of recognized query actions in alphabetical order.
func (p NSLCDProfile) Commands() []string {
	commands := make([]string, 0, len(nslcdCommands))
	for _, command := range nslcdCommands {
		commands = append(commands, command)
	}
	sort.Strings(commands)
	return commands
}

// NSLCDRequest holds an action code and the query parameters applicable to it.
// An unrecognized action read from the wire has no decoded parameters.
type NSLCDRequest struct {
	Action   uint32
	Name     string
	Protocol string
	ID       uint32
	Address  netip.Addr
}

// Clear resets the request and drops its references to query strings.
func (r *NSLCDRequest) Clear() { *r = NSLCDRequest{} }

// NSLCDValidText accepts UTF-8 query text within the byte limit and without
// control characters. It also accepts empty strings.
func NSLCDValidText(text string) bool {
	return len(text) <= NSLCDMaxString && utf8.ValidString(text) &&
		!strings.ContainsFunc(text, unicode.IsControl)
}

// Validate checks that the parameters match a recognized action. The caller
// must reject unknown actions separately.
func (r *NSLCDRequest) Validate() error {
	if r == nil {
		return errors.New("missing nslcd request")
	}
	command, known := nslcdCommands[r.Action]
	if !known {
		return nil // The responder rejects these without consuming secret bodies.
	}
	named := strings.HasSuffix(command, "_BYNAME") || command == "GROUP_BYMEMBER"
	numbered := command == "PASSWD_BYUID" || command == "GROUP_BYGID" || command == "SERVICE_BYNUMBER"
	addressed := strings.HasSuffix(command, "_BYADDR")
	service := strings.HasPrefix(command, "SERVICE_") && command != "SERVICE_ALL"
	if named && (r.Name == "" || !NSLCDValidText(r.Name)) || !named && r.Name != "" ||
		!numbered && r.ID != 0 || !service && r.Protocol != "" || !NSLCDValidText(r.Protocol) ||
		!addressed && r.Address.IsValid() ||
		addressed && (!r.Address.IsValid() || r.Address.Zone() != "" || command == "NETWORK_BYADDR" && !r.Address.Is4()) ||
		command == "SERVICE_BYNUMBER" && r.ID > 65535 {
		return errors.New("invalid nslcd query parameters")
	}
	return nil
}

// ReadRequest checks the network-byte-order header and decodes and validates
// parameters for recognized actions. For an unknown action it returns after
// reading only the header.
func (p NSLCDProfile) ReadRequest(reader io.Reader) (*NSLCDRequest, error) {
	if registered, err := NSLCDProfileByID(p.id); err != nil || registered != p {
		return nil, errors.New("invalid nslcd profile")
	}
	var header [NSLCDHeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		switch err {
		case io.EOF:
			return nil, io.EOF
		case io.ErrUnexpectedEOF:
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, fmt.Errorf("read nslcd request header: %w", err)
		}
	}
	if binary.BigEndian.Uint32(header[:4]) != NSLCDVersion {
		return nil, errors.New("unsupported nslcd version")
	}
	request := &NSLCDRequest{Action: binary.BigEndian.Uint32(header[4:])}
	command, known := p.Command(request.Action)
	if !known {
		return request, nil
	}
	word := func() (uint32, error) {
		var data [4]byte
		_, err := io.ReadFull(reader, data[:])
		return binary.BigEndian.Uint32(data[:]), err
	}
	text := func() (string, error) {
		length, err := word()
		if err != nil {
			return "", err
		}
		if length > NSLCDMaxString {
			return "", errors.New("nslcd string exceeds query bound")
		}
		data := make([]byte, int(length))
		if _, err := io.ReadFull(reader, data); err != nil {
			switch err {
			case io.EOF:
				return "", io.EOF
			case io.ErrUnexpectedEOF:
				return "", io.ErrUnexpectedEOF
			default:
				return "", fmt.Errorf("read nslcd string: %w", err)
			}
		}
		value := string(data)
		if !NSLCDValidText(value) {
			return "", errors.New("invalid nslcd string")
		}
		return value, nil
	}
	var err error
	switch {
	case strings.HasSuffix(command, "_BYNAME") || command == "GROUP_BYMEMBER":
		request.Name, err = text()
	case command == "PASSWD_BYUID" || command == "GROUP_BYGID" || command == "SERVICE_BYNUMBER":
		request.ID, err = word()
	case strings.HasSuffix(command, "_BYADDR"):
		var family, length uint32
		family, err = word()
		if err == nil {
			length, err = word()
		}
		if err == nil && (family != 2 && family != 10 || family == 2 && length != 4 || family == 10 && length != 16 ||
			command == "NETWORK_BYADDR" && family != 2) {
			err = errors.New("invalid nslcd address family/length")
		}
		if err == nil {
			var data [16]byte
			_, err = io.ReadFull(reader, data[:length])
			if err == nil {
				request.Address, _ = netip.AddrFromSlice(data[:length])
			}
		}
	}
	if err == nil && (command == "SERVICE_BYNAME" || command == "SERVICE_BYNUMBER") {
		request.Protocol, err = text()
	}
	if err == nil {
		err = request.Validate()
	}
	if err != nil {
		request.Clear()
		return nil, fmt.Errorf("nslcd request: %w", err)
	}
	return request, nil
}
