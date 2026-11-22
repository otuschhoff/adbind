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

var nativeWinbindProfiles = []NativeWinbindProfile{
	{"ubuntu2204-amd64", "amd64", 31, 2128, 312, 2120},
	{"ubuntu2404-amd64", "amd64", 32, 2136, 320, 2128},
	{"debian12-amd64", "amd64", 32, 2136, 320, 2128},
	{"debian13-amd64", "amd64", 33, 2136, 320, 2128},
	{"rocky9-amd64", "amd64", 33, 2136, 320, 2128},
	{"leap16-amd64", "amd64", 33, 2136, 320, 2128},
	{"fedora44-amd64", "amd64", 33, 2136, 320, 2128},
	{"debian12-i386", "i386", 32, 2136, 320, 2128},
}

// NativeWinbindProfiles returns a copy of the registered native client profiles.
func NativeWinbindProfiles() []NativeWinbindProfile {
	return append([]NativeWinbindProfile(nil), nativeWinbindProfiles...)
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
	end := bytes.IndexByte(field, 0)
	if end < 0 {
		return "", errors.New("unterminated native winbind string")
	}
	if !utf8.Valid(field[:end]) {
		return "", errors.New("invalid native winbind string encoding")
	}
	return string(field[:end]), nil
}

// ReadRequest reads one little-endian request for the registered layout. It
// validates framing, text fields, and the trailing payload size without
// interpreting command data.
func (p NativeWinbindProfile) ReadRequest(reader io.Reader) (*NativeWinbindRequest, error) {
	registered, err := NativeWinbindProfileByID(p.id)
	if err != nil || registered != p {
		return nil, errors.New("invalid native winbind profile")
	}
	fixed := make([]byte, p.requestSize)
	defer clear(fixed)
	if _, lengthErr := io.ReadFull(reader, fixed[:4]); lengthErr != nil {
		switch lengthErr {
		case io.EOF:
			return nil, io.EOF
		case io.ErrUnexpectedEOF:
			return nil, io.ErrUnexpectedEOF
		default:
			return nil, fmt.Errorf("read native winbind request length: %w", lengthErr)
		}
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
	domain, err := NativeWinbindString(fixed[24:280])
	if err != nil {
		return nil, err
	}
	client, err := NativeWinbindString(fixed[280:312])
	if err != nil {
		return nil, err
	}
	request := &NativeWinbindRequest{
		Command:    binary.LittleEndian.Uint32(fixed[4:]),
		PID:        binary.LittleEndian.Uint32(fixed[12:]),
		WBFlags:    binary.LittleEndian.Uint32(fixed[16:]),
		Flags:      binary.LittleEndian.Uint32(fixed[20:]),
		Domain:     domain,
		ClientName: client,
		Data:       append([]byte(nil), fixed[p.dataOffset:p.dataOffset+NativeWinbindRequestData]...),
		Extra:      make([]byte, int(extraLength)),
	}
	if _, err := io.ReadFull(reader, request.Extra); err != nil {
		request.Clear()
		return nil, fmt.Errorf("native winbind extra data: %w", err)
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
		binary.LittleEndian.PutUint32(response[4:], 2)
	}
	copy(response[8:4000], data)
	copy(response[NativeWinbindResponseSize:], extra)
	return response, nil
}
