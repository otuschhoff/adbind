package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

// Native winbind frame sizes are in bytes. NativeWinbindMaxExtra bounds the
// trailing payload in either direction, separately from the fixed frame.
const (
	NativeWinbindMaxExtra     = 128 << 10
	NativeWinbindResponseSize = 4008
	NativeWinbindResponseData = 3992
	NativeWinbindRequestData  = 1800

	nativeWinbindCmdOff      = 4
	nativeWinbindPIDOff      = 12
	nativeWinbindWBFlagsOff  = 16
	nativeWinbindFlagsOff    = 20
	nativeWinbindDomainStart = 24
	nativeWinbindDomainEnd   = 280
	nativeWinbindClientEnd   = 312
	nativeWinbindRespDataOff = 8
	nativeWinbindRespDataEnd = nativeWinbindRespDataOff + NativeWinbindResponseData
)

// NativeWinbindProfile identifies a frozen client/server ABI, not an
// autodetected interface number. Its layout cannot be modified by callers.
type NativeWinbindProfile struct {
	id             string
	clientABI      string
	version        int
	requestSize    int
	dataOffset     int
	extraLenOffset int
}

//nolint:gochecknoglobals // Immutable native winbind client profile registry.
var nativeWinbindProfiles = [...]NativeWinbindProfile{
	{profileUbuntu2204AMD64, clientABIAMD64, ProtocolVersion31, nativeLayout32Size, nativeLayout32DataOffset, nativeLayout32ExtraOffset},
	{profileUbuntu2404AMD64, clientABIAMD64, ProtocolVersion32, nativeLayout64Size, nativeLayout64DataOffset, nativeLayout64ExtraOffset},
	{profileDebian12AMD64, clientABIAMD64, ProtocolVersion32, nativeLayout64Size, nativeLayout64DataOffset, nativeLayout64ExtraOffset},
	{profileDebian13AMD64, clientABIAMD64, ProtocolVersion33, nativeLayout64Size, nativeLayout64DataOffset, nativeLayout64ExtraOffset},
	{profileRocky9AMD64, clientABIAMD64, ProtocolVersion33, nativeLayout64Size, nativeLayout64DataOffset, nativeLayout64ExtraOffset},
	{profileLeap16AMD64, clientABIAMD64, ProtocolVersion33, nativeLayout64Size, nativeLayout64DataOffset, nativeLayout64ExtraOffset},
	{profileFedora44AMD64, clientABIAMD64, ProtocolVersion33, nativeLayout64Size, nativeLayout64DataOffset, nativeLayout64ExtraOffset},
	{profileDebian12I386, clientABII386, ProtocolVersion32, nativeLayout64Size, nativeLayout64DataOffset, nativeLayout64ExtraOffset},
}

// NativeWinbindProfiles returns the registered profiles in a caller-owned slice.
func NativeWinbindProfiles() []NativeWinbindProfile {
	profiles := make([]NativeWinbindProfile, len(nativeWinbindProfiles))
	copy(profiles, nativeWinbindProfiles[:])
	return profiles
}

// NativeWinbindProfileByID selects a registered profile by exact ID, rather
// than inferring the client layout from a packet.
func NativeWinbindProfileByID(id string) (NativeWinbindProfile, error) {
	for _, profile := range nativeWinbindProfiles {
		if profile.id == id {
			return profile, nil
		}
	}
	return NativeWinbindProfile{}, fmt.Errorf("unknown native winbind profile %q", id)
}

// ID returns the registry key for the pinned client build.
func (p NativeWinbindProfile) ID() string { return p.id }

// ClientABI returns the client architecture, which need not match the server.
func (p NativeWinbindProfile) ClientABI() string { return p.clientABI }

// InterfaceVersion returns the winbind interface version that defines the command enum.
func (p NativeWinbindProfile) InterfaceVersion() int { return p.version }

// RequestSize returns the fixed frame size in bytes, excluding trailing data.
func (p NativeWinbindProfile) RequestSize() int { return p.requestSize }

// DataOffset returns the byte offset of the command data union in the fixed frame.
func (p NativeWinbindProfile) DataOffset() int { return p.dataOffset }

// ExtraLenOffset returns the byte offset of the trailing payload's length field.
func (p NativeWinbindProfile) ExtraLenOffset() int { return p.extraLenOffset }

// Command returns only the source-derived enum name. Legacy support flags,
// replay aliases and length-based command resolution do not apply here.
func (p NativeWinbindProfile) Command(raw uint32) (string, bool) {
	command, found := NativeCommand(p.version, raw)
	return command.Name, found
}

// NativeWinbindRequest holds decoded header fields, the fixed command data
// union, and any separately framed trailing payload.
type NativeWinbindRequest struct {
	Command    uint32
	PID        uint32
	WBFlags    uint32
	Flags      uint32
	Domain     string
	ClientName string
	Data       []byte
	Extra      []byte
}

// Clear releases packet contents without retaining credential-shaped data
// received for commands that the public adapter must refuse.
func (r *NativeWinbindRequest) Clear() {
	if r == nil {
		return
	}
	clear(r.Data)
	clear(r.Extra)
	*r = NativeWinbindRequest{}
}

// NativeWinbindString rejects unterminated or invalid text instead of silently
// truncating a native fixed-width C string.
func NativeWinbindString(field []byte) (string, error) {
	before, _, ok := bytes.Cut(field, []byte{0})
	if !ok {
		return "", errors.New("unterminated native winbind string")
	}
	if !utf8.Valid(before) {
		return "", errors.New("invalid native winbind string encoding")
	}
	return string(before), nil
}

// ReadRequest reads one little-endian request for the registered layout. It
// validates framing, text fields, and the trailing payload size without
// interpreting command data.
func (p NativeWinbindProfile) ReadRequest(reader io.Reader) (*NativeWinbindRequest, error) {
	if reader == nil {
		return nil, errors.New("native winbind reader is nil")
	}
	registered, err := NativeWinbindProfileByID(p.id)
	if err != nil || registered != p {
		return nil, errors.New("invalid native winbind profile")
	}
	var fixedBuf [nativeLayout64Size]byte
	fixed := fixedBuf[:p.requestSize]
	defer clear(fixed)
	if lengthErr := readFramedBytes(reader, fixed[:4], "read native winbind request length"); lengthErr != nil {
		return nil, lengthErr
	}
	if int64(binary.LittleEndian.Uint32(fixed[:4])) != int64(p.requestSize) {
		return nil, errors.New("native winbind request length does not match configured profile")
	}
	if _, bodyErr := io.ReadFull(reader, fixed[4:]); bodyErr != nil {
		return nil, fmt.Errorf("native winbind fixed request: %w", bodyErr)
	}
	extraLength := binary.LittleEndian.Uint32(fixed[p.extraLenOffset:])
	if extraLength > NativeWinbindMaxExtra {
		return nil, errors.New("native winbind request extra data exceeds profile limit")
	}
	if fixed[p.extraLenOffset+4] != 0 {
		return nil, errors.New("invalid native winbind request terminator")
	}
	domain, err := NativeWinbindString(fixed[nativeWinbindDomainStart:nativeWinbindDomainEnd])
	if err != nil {
		return nil, err
	}
	client, err := NativeWinbindString(fixed[nativeWinbindDomainEnd:nativeWinbindClientEnd])
	if err != nil {
		return nil, err
	}
	request := &NativeWinbindRequest{
		Command:    binary.LittleEndian.Uint32(fixed[nativeWinbindCmdOff:]),
		PID:        binary.LittleEndian.Uint32(fixed[nativeWinbindPIDOff:]),
		WBFlags:    binary.LittleEndian.Uint32(fixed[nativeWinbindWBFlagsOff:]),
		Flags:      binary.LittleEndian.Uint32(fixed[nativeWinbindFlagsOff:]),
		Domain:     domain,
		ClientName: client,
		Data:       append([]byte(nil), fixed[p.dataOffset:p.dataOffset+NativeWinbindRequestData]...),
	}
	if extraLength > 0 {
		request.Extra = make([]byte, int(extraLength))
		if _, err := io.ReadFull(reader, request.Extra); err != nil {
			request.Clear()
			return nil, fmt.Errorf("native winbind extra data: %w", err)
		}
	}
	return request, nil
}

// MarshalNativeWinbindResponse uses a new zeroed native buffer on every reply.
// The pointer union, padding and unused command data never contain replay
// overrides, preceding replies or process addresses.
func MarshalNativeWinbindResponse(ok bool, data, extra []byte) ([]byte, error) {
	extraSize := len(extra)
	if len(data) > NativeWinbindResponseData || extraSize > NativeWinbindMaxExtra {
		return nil, errors.New("native winbind response exceeds profile limit")
	}
	if !ok && (len(data) != 0 || len(extra) != 0) {
		return nil, errors.New("native winbind error response must not contain data")
	}
	response := make([]byte, NativeWinbindResponseSize+extraSize)
	binary.LittleEndian.PutUint32(response, NativeWinbindResponseSize+uint32(extraSize))
	if ok {
		binary.LittleEndian.PutUint32(response[4:], WinbindResultOK)
	}
	copy(response[nativeWinbindRespDataOff:nativeWinbindRespDataEnd], data)
	copy(response[NativeWinbindResponseSize:], extra)
	return response, nil
}
