// Package protocol implements the winbindd protocol for communication with NSS/PAM libraries.
// It provides structures and functions to parse and serialize winbindd requests and responses.
package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// Winbindd command codes define the operations supported by the protocol.
// These constants match the Samba winbindd protocol specification.
const (
	// WINBINDD_NULL is a no-op request used to verify connectivity
	WINBINDD_NULL = 0

	// Supported protocol versions (constants, not command codes):
	// Version 31: legacy compatibility mode
	// Version 32: compatibility mode
	// Version 33: current default mode

	// WINBINDD_GETPWNAM retrieves user information by username
	WINBINDD_GETPWNAM = 1
	// WINBINDD_GETPWUID retrieves user information by UID
	WINBINDD_GETPWUID = 2
	// WINBINDD_GETGRNAM retrieves group information by group name
	WINBINDD_GETGRNAM = 4
	// WINBINDD_GETGRGID retrieves group information by GID
	WINBINDD_GETGRGID = 5
	// WINBINDD_GETGROUPS retrieves list of group IDs for a user
	WINBINDD_GETGROUPS = 6
	WINBINDD_SETGRENT  = 7
	// WINBINDD_PAM_AUTH performs PAM authentication
	WINBINDD_PAM_AUTH    = 8
	WINBINDD_GETUSERSIDS = 10
	WINBINDD_LOOKUPSID   = 12
	WINBINDD_LOOKUPNAME  = 13
	WINBINDD_SID_TO_UID  = 14
	WINBINDD_SID_TO_GID  = 15
	WINBINDD_UID_TO_SID  = 16
	WINBINDD_GID_TO_SID  = 17
	// WINBINDD_LIST_USERS returns a list of all users
	WINBINDD_LIST_USERS = 18
	// WINBINDD_LIST_GROUPS returns a list of all groups
	WINBINDD_LIST_GROUPS   = 19
	WINBINDD_LIST_TRUSTDOM = 20
	WINBINDD_ALLOCATE_UID  = 43
	WINBINDD_ALLOCATE_GID  = 43
	WINBINDD_CHECK_MACHACC = 23
	// WINBINDD_PING is a health check command
	WINBINDD_PING = 25
	// WINBINDD_XIDS_TO_SIDS converts Unix UID/GID tokens to SID strings.
	WINBINDD_XIDS_TO_SIDS = 26
	// WINBINDD_INFO returns server information
	WINBINDD_INFO = 33
	// WINBINDD_INTERFACE_VERSION_OP returns the protocol version
	WINBINDD_INTERFACE_VERSION_OP = 27
	// WINBINDD_DOMAIN_NAME returns the domain name
	WINBINDD_DOMAIN_NAME = 34
	// WINBINDD_DOMAIN_INFO returns comprehensive domain information
	WINBINDD_DOMAIN_INFO = 35
	// WINBINDD_GETDCNAME returns a domain controller's name and address for a domain
	WINBINDD_GETDCNAME = 38
	// WINBINDD_DSGETDCNAME performs full DC lookup with site awareness and extended info
	WINBINDD_DSGETDCNAME = 37
	// WINBINDD_NETBIOS_NAME returns the NetBIOS name
	WINBINDD_NETBIOS_NAME = 42
	WINBINDD_GETGRENT     = 31
	// WINBINDD_INTERFACE_VERSION_QUERY = 32 is another way to query interface version (used by wbinfo -p)
	WINBINDD_INTERFACE_VERSION_QUERY = 32
	WINBINDD_GETPWENT                = 36
	WINBINDD_GETPWSID                = 49
	// NUM_CMDS is the total number of supported commands
	NUM_CMDS = 50
)

// Proto31CommandName returns the Samba 4.16.10 (interface version 31)
// command symbol for a raw command ID.
func Proto31CommandName(cmd uint32) string {
	if info, found := NativeCommand(31, cmd); found {
		return "WINBINDD_" + info.Name
	}
	return fmt.Sprintf("UNKNOWN_%d", cmd)
}

// Response flags control various aspects of the response behavior
const (
	WBFLAG_PAM_INFO3_NDR        = 0x0001
	WBFLAG_PAM_INFO3_TEXT       = 0x0002
	WBFLAG_PAM_USER_SESSION_KEY = 0x0004
	WBFLAG_PAM_LMKEY            = 0x0008
	WBFLAG_PAM_CONTACT_TRUSTDOM = 0x0010
	WBFLAG_QUERY_ONLY           = 0x0020
	WBFLAG_PAM_UNIX_NAME        = 0x0080
	WBFLAG_BIG_NTLMSSP_CHALL    = 0x0100
	WBFLAG_PAM_AUTH_PAC         = 0x2000
	WBFLAG_FROM_NSS             = 0x0800
)

// Result codes indicate the success or failure of a winbindd request.
// These values match enum winbindd_result in winbind_struct_protocol.h.
const (
	// WINBINDD_ERROR indicates failed operation
	WINBINDD_ERROR = 0
	// WINBINDD_PENDING indicates a pending operation
	WINBINDD_PENDING = 1
	// WINBINDD_OK indicates successful operation
	WINBINDD_OK = 2
)

// Protocol constants define fixed sizes and limits
const (
	// FSTRING_LEN is the fixed length for strings in the protocol
	FSTRING_LEN = 256
	// WINBINDD_MAX_EXTRA_DATA is the maximum size of extra data (1MB)
	WINBINDD_MAX_EXTRA_DATA = 1048576
)

// Protocol version constants (not command codes)
const (
	// DefaultProtocolVersion is the default protocol version (Samba 4.17+, v33)
	DefaultProtocolVersion = uint32(33)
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
	// Calculate which field and position based on offset
	if offset < 24 {
		return "" // Header area
	}
	offset -= 24 // Adjust for header

	// Build a contiguous view of all the fields
	allData := make([]byte, 0, 256*3+8+1024)
	allData = append(allData, r.Domain[:]...)
	allData = append(allData, r.Agent[:]...)
	allData = append(allData, r.AgentExtra[:]...)
	uidBytes := make([]byte, 4)
	gidBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(uidBytes, r.UID)
	binary.LittleEndian.PutUint32(gidBytes, r.GID)
	allData = append(allData, uidBytes...)
	allData = append(allData, gidBytes...)
	allData = append(allData, r.Data[:]...)

	if offset >= len(allData) {
		return ""
	}

	end := offset + length
	if end > len(allData) {
		end = len(allData)
	}

	return ExtractString(allData[offset:end])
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
	Name            [FSTRING_LEN]byte
	AltName         [FSTRING_LEN]byte
	SID             [FSTRING_LEN]byte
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
	if len(data) < 1824 || len(data) > WINBINDD_MAX_EXTRA_DATA {
		return nil, fmt.Errorf("invalid fixed request frame size")
	}

	req := &WinbinddRequest{
		Length:   binary.LittleEndian.Uint32(data[0:4]),
		Cmd:      binary.LittleEndian.Uint32(data[4:8]),
		OrigCmd:  binary.LittleEndian.Uint32(data[8:12]),
		Pid:      binary.LittleEndian.Uint32(data[12:16]),
		Flags:    binary.LittleEndian.Uint32(data[16:20]),
		ExtraLen: binary.LittleEndian.Uint32(data[20:24]),
	}
	if req.Length != 0 && (req.Length < 1824 || uint64(req.Length) > uint64(len(data))) {
		return nil, fmt.Errorf("declared request frame is unavailable")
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
	if req.ExtraLen > WINBINDD_MAX_EXTRA_DATA || uint64(req.ExtraLen) > uint64(len(data)-extraStart) {
		return nil, fmt.Errorf("declared request extra data is unavailable")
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
	case WINBINDD_GETPWUID:
		req.UID = decodeRequestedID(req, req.UID)
	case WINBINDD_GETGRGID:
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
	if req.Length >= 2136 {
		if commandDataID != 0 {
			return commandDataID
		}
		if canonical != 0 {
			return canonical
		}
	} else {
		if canonical != 0 {
			return canonical
		}
		if commandDataID != 0 {
			return commandDataID
		}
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
	if native || req.Length == 2096 {
		return true
	}
	if req.Flags == 0x00020000 {
		return true
	}
	caller := strings.TrimSpace(ExtractString(req.Agent[:]))
	return strings.EqualFold(caller, "nss_winbind")
}

// Serialize converts the response structure to bytes for transmission.
// It calculates lengths automatically and returns the serialized data.
func (r *WinbinddResponse) Serialize() ([]byte, error) {
	// Native Samba responses use an 8-byte length/result header in versions 31-33.
	dataSize := len(r.Data)
	extraLen := len(r.ExtraData)
	if extraLen > WINBINDD_MAX_EXTRA_DATA {
		return nil, fmt.Errorf("response extra data exceeds limit")
	}

	// Length includes header, fixed data, and any extra data.
	// Length = 8 (header: length + result) + data + extra
	r.Length = uint32(8 + dataSize + extraLen)

	wireLength := r.Length
	if r.WireLengthOverride > 0 {
		wireLength = r.WireLengthOverride
	}

	wire := make([]byte, 0, r.Length)
	wire = binary.LittleEndian.AppendUint32(wire, wireLength)
	wire = binary.LittleEndian.AppendUint32(wire, r.Result)
	wire = append(wire, r.Data[:]...)
	wire = append(wire, r.ExtraData...)
	return wire, nil
}

// ExtractString extracts a null-terminated string from a fixed-size byte array.
// It returns the string up to the first null byte, or the entire array if no null byte is found.
func ExtractString(b []byte) string {
	n := bytes.IndexByte(b, 0)
	if n == -1 {
		n = len(b)
	}
	return string(b[:n])
}

// SetString copies a string into a fixed-size byte array and null-terminates it.
// If the string is shorter than the array, a null byte is added after the string.
func SetString(dest []byte, src string) {
	copy(dest, src)
	if len(src) < len(dest) {
		dest[len(src)] = 0
	}
}
