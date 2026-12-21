package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"slices"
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

	nslcdAFInet  = 2
	nslcdAFInet6 = 10
	ipv4AddrLen  = 4
	ipv6AddrLen  = 16
)

// NSLCDProfile pins the original nss-pam-ldapd client, not PADL libnss-ldap.
// This subset uses network byte order on both ELF32 and ELF64 clients.
type NSLCDProfile struct {
	id, clientABI, version string
}

const (
	nslcdActionGroupByName     = 0x00040001
	nslcdActionGroupByGID      = 0x00040002
	nslcdActionGroupByMember   = 0x00040006
	nslcdActionGroupAll        = 0x00040008
	nslcdActionHostByName      = 0x00050001
	nslcdActionHostByAddr      = 0x00050002
	nslcdActionHostAll         = 0x00050008
	nslcdActionNetgroupByName  = 0x00060001
	nslcdActionNetworkByName   = 0x00070001
	nslcdActionNetworkByAddr   = 0x00070002
	nslcdActionNetworkAll      = 0x00070008
	nslcdActionPasswdByName    = 0x00080001
	nslcdActionPasswdByUID     = 0x00080002
	nslcdActionPasswdAll       = 0x00080008
	nslcdActionServiceByName   = 0x000b0001
	nslcdActionServiceByNumber = 0x000b0002
	nslcdActionServiceAll      = 0x000b0008
)

//nolint:gochecknoglobals // Immutable nslcd client profile registry.
var nslcdProfiles = [...]NSLCDProfile{
	{profileUbuntu2204AMD64, clientABIAMD64, "0.9.12-2"},
	{profileUbuntu2404AMD64, clientABIAMD64, "0.9.12-4build1"},
	{profileDebian12AMD64, clientABIAMD64, "0.9.12-4"},
	{profileDebian13AMD64, clientABIAMD64, "0.9.13-1"},
	{profileDebian12I386, clientABII386, "0.9.12-4"},
}

// NSLCDProfiles returns the registered profiles in a caller-owned slice.
func NSLCDProfiles() []NSLCDProfile {
	profiles := make([]NSLCDProfile, len(nslcdProfiles))
	copy(profiles, nslcdProfiles[:])
	return profiles
}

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

type nslcdAction struct {
	code uint32
	name string
}

//nolint:gochecknoglobals // Immutable nslcd NSS action table.
var nslcdActionTable = [...]nslcdAction{
	{code: nslcdActionGroupByName, name: "GROUP_BYNAME"},
	{code: nslcdActionGroupByGID, name: "GROUP_BYGID"},
	{code: nslcdActionGroupByMember, name: "GROUP_BYMEMBER"},
	{code: nslcdActionGroupAll, name: "GROUP_ALL"},
	{code: nslcdActionHostByName, name: "HOST_BYNAME"},
	{code: nslcdActionHostByAddr, name: "HOST_BYADDR"},
	{code: nslcdActionHostAll, name: "HOST_ALL"},
	{code: nslcdActionNetgroupByName, name: "NETGROUP_BYNAME"},
	{code: nslcdActionNetworkByName, name: "NETWORK_BYNAME"},
	{code: nslcdActionNetworkByAddr, name: "NETWORK_BYADDR"},
	{code: nslcdActionNetworkAll, name: "NETWORK_ALL"},
	{code: nslcdActionPasswdByName, name: "PASSWD_BYNAME"},
	{code: nslcdActionPasswdByUID, name: "PASSWD_BYUID"},
	{code: nslcdActionPasswdAll, name: "PASSWD_ALL"},
	{code: nslcdActionServiceByName, name: "SERVICE_BYNAME"},
	{code: nslcdActionServiceByNumber, name: "SERVICE_BYNUMBER"},
	{code: nslcdActionServiceAll, name: "SERVICE_ALL"},
}

// Command maps an action code to a name in the implemented NSS query subset.
func (p NSLCDProfile) Command(action uint32) (string, bool) {
	return nslcdActionName(action)
}

func nslcdActionName(action uint32) (string, bool) {
	for _, entry := range nslcdActionTable {
		if entry.code == action {
			return entry.name, true
		}
	}
	return "", false
}

// Commands returns the names of recognized query actions in alphabetical order.
func (p NSLCDProfile) Commands() []string {
	commands := make([]string, 0, len(nslcdActionTable))
	for _, action := range nslcdActionTable {
		commands = append(commands, action.name)
	}
	slices.Sort(commands)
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
func (r *NSLCDRequest) Clear() {
	if r == nil {
		return
	}
	*r = NSLCDRequest{}
}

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
	invalidID := !numbered && r.ID != 0 || command == "SERVICE_BYNUMBER" && r.ID > math.MaxUint16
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
	if reader == nil {
		return nil, errors.New("nslcd reader is nil")
	}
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
	var buf [NSLCDMaxString]byte
	data := buf[:length]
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
	if (family != nslcdAFInet || length != ipv4AddrLen) && (family != nslcdAFInet6 || length != ipv6AddrLen || ipv4Only) {
		return netip.Addr{}, fmt.Errorf("nslcd request: %w", errors.New("invalid nslcd address family/length"))
	}
	var data [ipv6AddrLen]byte
	if _, err := io.ReadFull(reader, data[:length]); err != nil {
		return netip.Addr{}, fmt.Errorf("nslcd request: %w", err)
	}
	address, _ := netip.AddrFromSlice(data[:length])
	return address, nil
}
