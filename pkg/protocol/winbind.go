// Package protocol implements the winbindd protocol for communication with NSS/PAM libraries.
// It provides structures and functions to parse and serialize winbindd requests and responses.
package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// Winbindd command codes define the operations supported by the protocol.
// These constants match the Samba winbindd protocol specification.
const (
	// WinbindCmdNull is a no-op request used to verify connectivity
	WinbindCmdNull = 0

	// Supported protocol versions (constants, not command codes):
	// Version 31: legacy compatibility mode
	// Version 32: compatibility mode
	// Version 33: current default mode

	// WinbindCmdGetUserByName retrieves user information by username
	WinbindCmdGetUserByName = 1
	// WinbindCmdGetUserByUID retrieves user information by UID
	WinbindCmdGetUserByUID = 2
	// WinbindCmdGetGroupByName retrieves group information by group name
	WinbindCmdGetGroupByName = 4
	// WinbindCmdGetGroupByGID retrieves group information by GID
	WinbindCmdGetGroupByGID = 5
	// WinbindCmdGetGroups retrieves list of group IDs for a user
	WinbindCmdGetGroups       = 6
	WinbindCmdSetGroupEntries = 7
	// WinbindCmdPAMAuth performs PAM authentication
	WinbindCmdPAMAuth     = 8
	WinbindCmdGetUserSIDs = 10
	WinbindCmdLookupSID   = 12
	WinbindCmdLookupName  = 13
	WinbindCmdSIDToUID    = 14
	WinbindCmdSIDToGID    = 15
	WinbindCmdUIDToSID    = 16
	WinbindCmdGIDToSID    = 17
	// WinbindCmdListUsers returns a list of all users
	WinbindCmdListUsers = 18
	// WinbindCmdListGroups returns a list of all groups
	WinbindCmdListGroups          = 19
	WinbindCmdListTrustedDomains  = 20
	WinbindCmdAllocateUID         = 43
	WinbindCmdAllocateGID         = 43
	WinbindCmdCheckMachineAccount = 23
	// WinbindCmdPing is a health check command
	WinbindCmdPing = 25
	// WinbindCmdUnixIDsToSIDs converts Unix UID/GID tokens to SID strings.
	WinbindCmdUnixIDsToSIDs = 26
	// WinbindCmdInfo returns server information
	WinbindCmdInfo = 33
	// WinbindCmdInterfaceVersion returns the protocol version
	WinbindCmdInterfaceVersion = 27
	// WinbindCmdDomainName returns the domain name
	WinbindCmdDomainName = 34
	// WinbindCmdDomainInfo returns comprehensive domain information
	WinbindCmdDomainInfo = 35
	// WinbindCmdGetDCName returns a domain controller's name and address for a domain
	WinbindCmdGetDCName = 38
	// WinbindCmdDSGetDCName performs full DC lookup with site awareness and extended info
	WinbindCmdDSGetDCName = 37
	// WinbindCmdNetBIOSName returns the NetBIOS name
	WinbindCmdNetBIOSName   = 42
	WinbindCmdGetGroupEntry = 31
	// WinbindCmdInterfaceVersionQuery = 32 is another way to query interface version (used by wbinfo -p)
	WinbindCmdInterfaceVersionQuery = 32
	WinbindCmdGetUserEntry          = 36
	WinbindCmdGetUserBySID          = 49
	// WinbindCmdCount is the total number of supported commands
	WinbindCmdCount = 50
)

// Proto31CommandName returns the Samba 4.16.10 (interface version 31)
// command symbol for a raw command ID.
func Proto31CommandName(cmd uint32) string {
	if info, found := NativeCommand(ProtocolVersion31, cmd); found {
		return "WINBINDD_" + info.Name
	}
	return fmt.Sprintf("UNKNOWN_%d", cmd)
}

// Response flags control various aspects of the response behavior
const (
	WinbindFlagPAMInfo3NDR             = 0x0001
	WinbindFlagPAMInfo3Text            = 0x0002
	WinbindFlagPAMUserSessionKey       = 0x0004
	WinbindFlagPAMLMKey                = 0x0008
	WinbindFlagPAMContactTrustedDomain = 0x0010
	WinbindFlagQueryOnly               = 0x0020
	WinbindFlagPAMUnixName             = 0x0080
	WinbindFlagBigNTLMSSPChallenge     = 0x0100
	WinbindFlagPAMAuthPAC              = 0x2000
	WinbindFlagFromNSS                 = 0x0800
)

// Result codes indicate the success or failure of a winbindd request.
// These values match enum winbindd_result in winbind_struct_protocol.h.
const (
	// WinbindResultError indicates failed operation
	WinbindResultError = 0
	// WinbindResultPending indicates a pending operation
	WinbindResultPending = 1
	// WinbindResultOK indicates successful operation
	WinbindResultOK = 2
)

// Protocol constants define fixed sizes and limits
const (
	// WinbindFixedStringLen is the fixed length for strings in the protocol
	WinbindFixedStringLen = 256
	// WinbindMaxExtraData is the maximum size of extra data (1MB)
	WinbindMaxExtraData = 1048576
)

// Protocol version constants (not command codes)
const (
	// ProtocolVersion31 is the Samba 4.16 legacy compatibility interface version.
	ProtocolVersion31 = 31
	// ProtocolVersion32 is the Samba 4.17 compatibility interface version.
	ProtocolVersion32 = 32
	// ProtocolVersion33 is the current default Samba interface version.
	ProtocolVersion33 = 33
	// DefaultProtocolVersion is the default protocol version (Samba 4.17+, v33)
	DefaultProtocolVersion = uint32(ProtocolVersion33)
	// WinbindResponseStructVersion is the legacy replay response structure version.
	WinbindResponseStructVersion = 2
)

const (
	winbindRequestHeaderBytes    = 24
	winbindRequestDataBytes      = 1024
	winbindUint32Bytes           = 4
	winbindRequestBodyBytes      = WinbindFixedStringLen*3 + winbindUint32Bytes*2 + winbindRequestDataBytes
	winbindLegacyFixedFrameBytes = winbindRequestHeaderBytes + winbindRequestBodyBytes
	winbindFlagNSSLayout         = 0x00020000
)

// WinbinddRequest represents a winbindd protocol request from NSS/PAM libraries.
type WinbinddRequest struct {
	Length      uint32
	Cmd         uint32
	OrigCmd     uint32
	Pid         uint32
	Flags       uint32
	ExtraLen    uint32
	ExtraData   []byte
	CommandData []byte
	Domain      [256]byte
	Agent       [256]byte
	AgentExtra  [256]byte
	UID         uint32
	GID         uint32
	Data        [1024]byte
}

// GetFstringAt extracts a null-terminated string at a specific byte offset within the request.
// This is used to handle commands where the data is at non-standard offsets.
func (r *WinbinddRequest) GetFstringAt(offset int, length int) string {
	if r == nil || length <= 0 || offset < winbindRequestHeaderBytes {
		return ""
	}
	offset -= winbindRequestHeaderBytes
	if offset >= winbindRequestBodyBytes {
		return ""
	}
	end := min(offset+length, winbindRequestBodyBytes)
	if slice, ok := r.contiguousBodySlice(offset, end); ok {
		return ExtractString(slice)
	}

	var allData [winbindRequestBodyBytes]byte
	const (
		agentOff      = WinbindFixedStringLen
		agentExtraOff = WinbindFixedStringLen * 2
		uidOff        = WinbindFixedStringLen * 3
		gidOff        = uidOff + winbindUint32Bytes
		dataOff       = gidOff + winbindUint32Bytes
	)
	copy(allData[:agentOff], r.Domain[:])
	copy(allData[agentOff:agentExtraOff], r.Agent[:])
	copy(allData[agentExtraOff:uidOff], r.AgentExtra[:])
	binary.LittleEndian.PutUint32(allData[uidOff:gidOff], r.UID)
	binary.LittleEndian.PutUint32(allData[gidOff:dataOff], r.GID)
	copy(allData[dataOff:], r.Data[:])
	return ExtractString(allData[offset:end])
}

func (r *WinbinddRequest) contiguousBodySlice(offset, end int) ([]byte, bool) {
	const (
		agentOff      = WinbindFixedStringLen
		agentExtraOff = WinbindFixedStringLen * 2
		uidOff        = WinbindFixedStringLen * 3
		dataOff       = uidOff + winbindUint32Bytes*2
	)
	switch {
	case end <= agentOff:
		return r.Domain[offset:end], true
	case offset >= agentOff && end <= agentExtraOff:
		return r.Agent[offset-agentOff : end-agentOff], true
	case offset >= agentExtraOff && end <= uidOff:
		return r.AgentExtra[offset-agentExtraOff : end-agentExtraOff], true
	case offset >= dataOff:
		return r.Data[offset-dataOff : end-dataOff], true
	default:
		return nil, false
	}
}

// WinbinddResponse represents a winbindd protocol response sent to NSS/PAM libraries.
type WinbinddResponse struct {
	Length        uint32
	StructVersion uint32 // Legacy replay metadata; not the native wire result.
	Result        uint32
	ExtraLen      uint32
	ExtraData     []byte
	// WireLengthOverride, when non-zero, is written into the first uint32 length
	// field without changing the actual serialized byte count. This is only used
	// for strict replay compatibility with traces that captured truncated reads.
	WireLengthOverride uint32
	Data               [4000]byte // Fixed size DATA buffer: [0:4]=count, [4:3992]=padding (zeros), [3992:4000]=padding
	// Note: The last 6-8 bytes of Data in reference captures may contain uninitialized memory
	// from winbindd's internal buffer. These bytes should be zeros in proper implementations.
}

// Winpasswd represents Unix passwd entry information for a user.
type Winpasswd struct {
	PWName   [256]byte
	PWPasswd [256]byte
	PWUID    uint32
	PWGID    uint32
	PWGecos  [256]byte
	PWDir    [256]byte
	PWShell  [256]byte
}

// Wingroup represents Unix group entry information for a group.
type Wingroup struct {
	GRName   [256]byte
	GRPasswd [256]byte
	GRGID    uint32
	NumGrMem uint32
	// Group members would be in extra_data
}

// WinbinddDomainInfo represents winbindd domain information returned for WINBINDD_DOMAIN_INFO.
// The flags are encoded as three bytes following the string fields.
type WinbinddDomainInfo struct {
	Name            [WinbindFixedStringLen]byte
	AltName         [WinbindFixedStringLen]byte
	SID             [WinbindFixedStringLen]byte
	NativeMode      uint8
	ActiveDirectory uint8
	Primary         uint8
	Padding         uint8
}

// WinbinddDCInfo represents domain controller information returned for WINBINDD_GETDCNAME.
// The DC name and IP address are returned in extra_data as null-terminated strings.
type WinbinddDCInfo struct {
	NumDCs  uint32    // Number of DCs available (informational, currently 1)
	Padding [252]byte // Padding to align the structure
}

// ParseRequest reads and parses a winbindd request from raw bytes.
// It returns an error if the data is too short or malformed.
func ParseRequest(data []byte) (*WinbinddRequest, error) {
	if len(data) < winbindLegacyFixedFrameBytes || len(data) > WinbindMaxExtraData {
		return nil, errors.New("invalid fixed request frame size")
	}

	req := &WinbinddRequest{
		Length:   binary.LittleEndian.Uint32(data[0:4]),
		Cmd:      binary.LittleEndian.Uint32(data[4:8]),
		OrigCmd:  binary.LittleEndian.Uint32(data[8:12]),
		Pid:      binary.LittleEndian.Uint32(data[12:16]),
		Flags:    binary.LittleEndian.Uint32(data[16:20]),
		ExtraLen: binary.LittleEndian.Uint32(data[20:24]),
	}
	if req.Length != 0 && (req.Length < winbindLegacyFixedFrameBytes || uint64(req.Length) > uint64(len(data))) {
		return nil, errors.New("declared request frame is unavailable")
	}
	dataOffset, extraOffset, native := NativeRequestLayout(req.Length)
	if native {
		req.ExtraLen = binary.LittleEndian.Uint32(data[extraOffset : extraOffset+4])
		req.Flags = binary.LittleEndian.Uint32(data[20:24])
		req.CommandData = append([]byte(nil), data[dataOffset:extraOffset]...)
	}

	copy(req.Domain[:], data[24:280])
	copy(req.Agent[:], data[280:536])
	copy(req.AgentExtra[:], data[536:792])
	req.UID = binary.LittleEndian.Uint32(data[792:796])
	req.GID = binary.LittleEndian.Uint32(data[796:800])
	copy(req.Data[:], data[800:1824])
	extraStart := 1824
	if native {
		extraStart = int(req.Length)
	}

	// Read extra data if present
	if req.ExtraLen > WinbindMaxExtraData || int64(req.ExtraLen) > int64(len(data)-extraStart) {
		return nil, errors.New("declared request extra data is unavailable")
	}
	if req.ExtraLen > 0 {
		req.ExtraData = append([]byte(nil), data[extraStart:extraStart+int(req.ExtraLen)]...)
	}

	decodeCommandOverlayFields(req)

	return req, nil
}

func decodeCommandOverlayFields(req *WinbinddRequest) {
	if req == nil {
		return
	}

	switch req.Cmd {
	case WinbindCmdGetUserByUID:
		req.UID = decodeRequestedID(req, req.UID)
	case WinbindCmdGetGroupByGID:
		req.GID = decodeRequestedID(req, req.GID)
	}
}

func decodeRequestedID(req *WinbinddRequest, canonical uint32) uint32 {
	if req == nil {
		return canonical
	}

	// In the 2136-byte request layout, command-specific numeric arguments are at
	// the start of command data, which maps to Agent[40:44] in this parser.
	commandDataID := binary.LittleEndian.Uint32(req.Agent[40:44])
	if commandDataID != 0 && (req.Length >= nativeLayout64Size || canonical == 0) {
		return commandDataID
	}
	if canonical != 0 {
		return canonical
	}

	if isNSSWinbindLayout(req) {
		if compatID := binary.LittleEndian.Uint32(req.Agent[32:36]); compatID != 0 {
			return compatID
		}
	}

	return canonical
}

func isNSSWinbindLayout(req *WinbinddRequest) bool {
	if req == nil {
		return false
	}
	_, _, native := NativeRequestLayout(req.Length)
	if native || req.Length == legacyFixedRequestLength {
		return true
	}
	if req.Flags == winbindFlagNSSLayout {
		return true
	}
	caller := strings.TrimSpace(ExtractString(req.Agent[:]))
	return strings.EqualFold(caller, "nss_winbind")
}

// Serialize converts the response structure to bytes for transmission.
// It calculates lengths automatically and returns the serialized data.
func (r *WinbinddResponse) Serialize() ([]byte, error) {
	if r == nil {
		return nil, errors.New("winbind response is nil")
	}
	header, err := r.EncodeHeader()
	if err != nil {
		return nil, err
	}
	wire := make([]byte, 0, r.Length)
	wire = append(wire, header[:]...)
	wire = append(wire, r.Data[:]...)
	wire = append(wire, r.ExtraData...)
	return wire, nil
}

// EncodeHeader validates the response size and returns the native length/result
// header. On success, Length holds the actual frame size, even if the encoded
// length is overridden for replay. Send Data and ExtraData after the header.
func (r *WinbinddResponse) EncodeHeader() ([8]byte, error) {
	var header [8]byte
	if r == nil {
		return header, errors.New("winbind response is nil")
	}
	extraLen := len(r.ExtraData)
	if extraLen > WinbindMaxExtraData {
		return header, errors.New("response extra data exceeds limit")
	}

	r.Length = uint32(len(header) + len(r.Data) + extraLen)

	wireLength := r.Length
	if r.WireLengthOverride > 0 {
		wireLength = r.WireLengthOverride
	}

	binary.LittleEndian.PutUint32(header[:4], wireLength)
	binary.LittleEndian.PutUint32(header[4:], r.Result)
	return header, nil
}

// ExtractString extracts a null-terminated string from a fixed-size byte array.
// It returns the string up to the first null byte, or the entire array if no null byte is found.
func ExtractString(b []byte) string {
	before, _, ok := bytes.Cut(b, []byte{0})
	if !ok {
		return string(b)
	}
	return string(before)
}

// SetString copies a string into a fixed-size byte array and null-terminates it.
// If the string is shorter than the array, a null byte is added after the string.
func SetString(dest []byte, src string) {
	copy(dest, src)
	if len(src) < len(dest) {
		dest[len(src)] = 0
	}
}
