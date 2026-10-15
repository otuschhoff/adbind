package protocol

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"
)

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

func NativeWinbindProfiles() []NativeWinbindProfile {
	return append([]NativeWinbindProfile(nil), nativeWinbindProfiles...)
}

func NativeWinbindProfileByID(id string) (NativeWinbindProfile, error) {
	for _, profile := range nativeWinbindProfiles {
		if profile.id == id {
			return profile, nil
		}
	}
	return NativeWinbindProfile{}, fmt.Errorf("unknown native winbind profile %q", id)
}

func (p NativeWinbindProfile) ID() string            { return p.id }
func (p NativeWinbindProfile) ClientABI() string     { return p.clientABI }
func (p NativeWinbindProfile) InterfaceVersion() int { return p.version }
func (p NativeWinbindProfile) RequestSize() int      { return p.requestSize }
func (p NativeWinbindProfile) DataOffset() int       { return p.dataOffset }
func (p NativeWinbindProfile) ExtraLenOffset() int   { return p.extraLenOffset }

// Command returns only the source-derived enum name. Legacy support flags,
// replay aliases and length-based command resolution do not apply here.
func (p NativeWinbindProfile) Command(raw uint32) (string, bool) {
	command, found := NativeCommand(p.version, raw)
	return command.Name, found
}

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

func (p NativeWinbindProfile) ReadRequest(reader io.Reader) (*NativeWinbindRequest, error) {
	registered, err := NativeWinbindProfileByID(p.id)
	if err != nil || registered != p {
		return nil, errors.New("invalid native winbind profile")
	}
	fixed := make([]byte, p.requestSize)
	defer clear(fixed)
	if _, err := io.ReadFull(reader, fixed[:4]); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(fixed[:4]) != uint32(p.requestSize) {
		return nil, errors.New("native winbind request length does not match configured profile")
	}
	if _, err := io.ReadFull(reader, fixed[4:]); err != nil {
		return nil, fmt.Errorf("native winbind fixed request: %w", err)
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
	if len(data) > NativeWinbindResponseData || len(extra) > NativeWinbindMaxExtra {
		return nil, errors.New("native winbind response exceeds profile limit")
	}
	if !ok && (len(data) != 0 || len(extra) != 0) {
		return nil, errors.New("native winbind error response must not contain data")
	}
	response := make([]byte, NativeWinbindResponseSize+len(extra))
	binary.LittleEndian.PutUint32(response, uint32(len(response)))
	if ok {
		binary.LittleEndian.PutUint32(response[4:], 2)
	}
	copy(response[8:4000], data)
	copy(response[NativeWinbindResponseSize:], extra)
	return response, nil
}
