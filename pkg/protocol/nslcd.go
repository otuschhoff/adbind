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

// NSLCDProfiles returns the registered profiles in a caller-owned slice.
func NSLCDProfiles() []NSLCDProfile {
	return []NSLCDProfile{
		{"ubuntu2204-amd64", "amd64", "0.9.12-2"},
		{"ubuntu2404-amd64", "amd64", "0.9.12-4build1"},
		{"debian12-amd64", "amd64", "0.9.12-4"},
		{"debian13-amd64", "amd64", "0.9.13-1"},
		{"debian12-i386", "i386", "0.9.12-4"},
	}
}

// NSLCDProfileByID selects a registered client build by exact ID.
func NSLCDProfileByID(id string) (NSLCDProfile, error) {
	for _, profile := range NSLCDProfiles() {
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

type nslcdAction struct {
	code uint32
	name string
}

func nslcdActions() [17]nslcdAction {
	return [...]nslcdAction{
		{code: 0x00040001, name: "GROUP_BYNAME"},
		{code: 0x00040002, name: "GROUP_BYGID"},
		{code: 0x00040006, name: "GROUP_BYMEMBER"},
		{code: 0x00040008, name: "GROUP_ALL"},
		{code: 0x00050001, name: "HOST_BYNAME"},
		{code: 0x00050002, name: "HOST_BYADDR"},
		{code: 0x00050008, name: "HOST_ALL"},
		{code: 0x00060001, name: "NETGROUP_BYNAME"},
		{code: 0x00070001, name: "NETWORK_BYNAME"},
		{code: 0x00070002, name: "NETWORK_BYADDR"},
		{code: 0x00070008, name: "NETWORK_ALL"},
		{code: 0x00080001, name: "PASSWD_BYNAME"},
		{code: 0x00080002, name: "PASSWD_BYUID"},
		{code: 0x00080008, name: "PASSWD_ALL"},
		{code: 0x000b0001, name: "SERVICE_BYNAME"},
		{code: 0x000b0002, name: "SERVICE_BYNUMBER"},
		{code: 0x000b0008, name: "SERVICE_ALL"},
	}
}

// Command maps an action code to a name in the implemented NSS query subset.
func (p NSLCDProfile) Command(action uint32) (string, bool) {
	return nslcdActionName(action)
}

func nslcdActionName(action uint32) (string, bool) {
	for _, entry := range nslcdActions() {
		if entry.code == action {
			return entry.name, true
		}
	}
	return "", false
}

// Commands returns the names of recognized query actions in alphabetical order.
func (p NSLCDProfile) Commands() []string {
	actions := nslcdActions()
	commands := make([]string, 0, len(actions))
	for _, action := range actions {
		commands = append(commands, action.name)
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
	command, known := nslcdActionName(r.Action)
	if !known {
		return nil // The responder rejects these without consuming secret bodies.
	}
	named := strings.HasSuffix(command, "_BYNAME") || command == "GROUP_BYMEMBER"
	numbered := command == "PASSWD_BYUID" || command == "GROUP_BYGID" || command == "SERVICE_BYNUMBER"
	addressed := strings.HasSuffix(command, "_BYADDR")
	service := strings.HasPrefix(command, "SERVICE_") && command != "SERVICE_ALL"
	invalidName := named && (r.Name == "" || !NSLCDValidText(r.Name)) || !named && r.Name != ""
	invalidID := !numbered && r.ID != 0 || command == "SERVICE_BYNUMBER" && r.ID > 65535
	invalidProtocol := !service && r.Protocol != "" || !NSLCDValidText(r.Protocol)
	if invalidName || invalidID || invalidProtocol || !validNSLCDAddress(command, addressed, r.Address) {
		return errors.New("invalid nslcd query parameters")
	}
	return nil
}

func validNSLCDAddress(command string, addressed bool, address netip.Addr) bool {
	if !addressed {
		return !address.IsValid()
	}
	return address.IsValid() && address.Zone() == "" && (command != "NETWORK_BYADDR" || address.Is4())
}

// ReadRequest checks the network-byte-order header and decodes and validates
// parameters for recognized actions. For an unknown action it returns after
// reading only the header.
func (p NSLCDProfile) ReadRequest(reader io.Reader) (*NSLCDRequest, error) {
	if registered, err := NSLCDProfileByID(p.id); err != nil || registered != p {
		return nil, errors.New("invalid nslcd profile")
	}
	action, headerErr := readNSLCDAction(reader)
	if headerErr != nil {
		return nil, headerErr
	}
	request := &NSLCDRequest{Action: action}
	command, known := p.Command(action)
	if !known {
		return request, nil
	}
	word := func() (uint32, error) {
		var data [4]byte
		_, err := io.ReadFull(reader, data[:])
		return binary.BigEndian.Uint32(data[:]), err
	}
	var err error
	switch {
	case strings.HasSuffix(command, "_BYNAME") || command == "GROUP_BYMEMBER":
		request.Name, err = readNSLCDText(reader, word)
	case command == "PASSWD_BYUID" || command == "GROUP_BYGID" || command == "SERVICE_BYNUMBER":
		request.ID, err = word()
	case strings.HasSuffix(command, "_BYADDR"):
		request.Address, err = readNSLCDAddress(reader, word, command == "NETWORK_BYADDR")
		if err != nil {
			request.Clear()
			return nil, err
		}
	}
	if err == nil && (command == "SERVICE_BYNAME" || command == "SERVICE_BYNUMBER") {
		request.Protocol, err = readNSLCDText(reader, word)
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

func readNSLCDAction(reader io.Reader) (uint32, error) {
	var header [NSLCDHeaderSize]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		switch err {
		case io.EOF:
			return 0, io.EOF
		case io.ErrUnexpectedEOF:
			return 0, io.ErrUnexpectedEOF
		default:
			return 0, fmt.Errorf("read nslcd request header: %w", err)
		}
	}
	if binary.BigEndian.Uint32(header[:4]) != NSLCDVersion {
		return 0, errors.New("unsupported nslcd version")
	}
	return binary.BigEndian.Uint32(header[4:]), nil
}

func readNSLCDText(reader io.Reader, word func() (uint32, error)) (string, error) {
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

func readNSLCDAddress(reader io.Reader, word func() (uint32, error), ipv4Only bool) (netip.Addr, error) {
	family, err := word()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("nslcd request: %w", err)
	}
	length, err := word()
	if err != nil {
		return netip.Addr{}, fmt.Errorf("nslcd request: %w", err)
	}
	if (family != 2 || length != 4) && (family != 10 || length != 16 || ipv4Only) {
		return netip.Addr{}, fmt.Errorf("nslcd request: %w", errors.New("invalid nslcd address family/length"))
	}
	var data [16]byte
	if _, err := io.ReadFull(reader, data[:length]); err != nil {
		return netip.Addr{}, fmt.Errorf("nslcd request: %w", err)
	}
	address, _ := netip.AddrFromSlice(data[:length])
	return address, nil
}
