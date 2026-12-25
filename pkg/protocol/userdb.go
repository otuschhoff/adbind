package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// User database Varlink names identify lookup and introspection interfaces
// separately from the adbind service. The framing and text limits are in bytes.
const (
	UserDBInterface     = "io.systemd.UserDatabase"
	UserDBCoreInterface = "org.varlink.service"
	UserDBService       = "io.adbind.UserDatabase"
	UserDBMaxRequest    = 8192
	UserDBMaxResponse   = 512 << 10
	UserDBMaxString     = 1024

	userDBMaxServiceNameLen = 96
	userDBDefaultObjectCap  = 4
	utf16HighSurrogateMin   = 0xd800
	utf16HighSurrogateMax   = 0xdbff
	utf16LowSurrogateMin    = 0xdc00
	utf16LowSurrogateMax    = 0xdfff
)

// UserDBInterfaceDescription is the Varlink introspection schema for the
// supported systemd user database methods and errors.
const UserDBInterfaceDescription = `interface io.systemd.UserDatabase

method GetUserRecord(uid: ?int, userName: ?string, service: string) -> (record: object, incomplete: ?bool)
method GetGroupRecord(gid: ?int, groupName: ?string, service: string) -> (record: object, incomplete: ?bool)
method GetMemberships(userName: ?string, groupName: ?string, service: string) -> (userName: string, groupName: string)

error NoRecordFound()
error BadService()
error ServiceNotAvailable()
error ConflictingRecordFound()
error EnumerationNotSupported()
`

// UserDBCoreInterfaceDescription is the Varlink introspection schema for
// service metadata and interface discovery.
const UserDBCoreInterfaceDescription = `interface org.varlink.service

method GetInfo() -> (vendor: string, product: string, version: string, url: string, interfaces: []string)
method GetInterfaceDescription(interface: string) -> (description: string)

error InterfaceNotFound(interface: string)
error MethodNotFound(method: string)
error MethodNotImplemented(method: string)
error InvalidParameter(parameter: string)
error PermissionDenied()
error ExpectedMore()
`

// UserDBProfile identifies a pinned systemd user database client build,
// including its treatment of null numeric selectors.
type UserDBProfile struct{ id, clientABI, version string }

//nolint:gochecknoglobals // Immutable systemd userdb client profile registry.
var userDBProfiles = [...]UserDBProfile{
	{profileUbuntu2404AMD64, clientABIAMD64, "255.4-1ubuntu8.17"},
	{profileDebian12AMD64, clientABIAMD64, "252.39-1~deb12u2"},
	{profileDebian13AMD64, clientABIAMD64, "257.13-1~deb13u1"},
	{profileLeap16AMD64, clientABIAMD64, "257.13-160000.4.1"},
	{profileFedora44AMD64, clientABIAMD64, "259.9-1.fc44"},
	{profileDebian12I386, clientABII386, "252.39-1~deb12u2"},
}

// UserDBProfiles returns the registered profiles in a caller-owned slice.
func UserDBProfiles() []UserDBProfile {
	profiles := make([]UserDBProfile, len(userDBProfiles))
	copy(profiles, userDBProfiles[:])
	return profiles
}

// UserDBProfileByID selects a registered client build by exact ID.
func UserDBProfileByID(id string) (UserDBProfile, error) {
	for _, profile := range userDBProfiles {
		if profile.id == id {
			return profile, nil
		}
	}
	return UserDBProfile{}, fmt.Errorf("unknown userdb profile %q", id)
}

// ID returns the registry key for the pinned client build.
func (p UserDBProfile) ID() string { return p.id }

// ClientABI returns the architecture of the pinned systemd client.
func (p UserDBProfile) ClientABI() string { return p.clientABI }

// Version returns the pinned systemd package version.
func (p UserDBProfile) Version() string { return p.version }

// NumericNullAsOmitted reports whether the pinned worker treats a null numeric
// selector as omitted. Older workers reject it despite the nullable IDL
// declarations, and null name selectors remain invalid.
func (p UserDBProfile) NumericNullAsOmitted() bool { return p.id == profileFedora44AMD64 }

// UserDBValidText accepts UTF-8 text within the byte limit and without control
// characters. Callers must check nonemptiness where the method requires it.
func UserDBValidText(value string) bool {
	return len(value) <= UserDBMaxString && utf8.ValidString(value) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

// UserDBValidService checks the syntax of a service name under io.adbind.
// It does not check whether that service is registered.
func UserDBValidService(value string) bool {
	if !strings.HasPrefix(value, "io.adbind.") || len(value) > userDBMaxServiceNameLen {
		return false
	}
	for part := range strings.SplitSeq(value, ".") {
		if !userDBValidServicePart(part) {
			return false
		}
	}
	return true
}

func userDBValidServicePart(part string) bool {
	if part == "" {
		return false
	}
	for i, c := range part {
		letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
		suffix := c >= '0' && c <= '9' || c == '_'
		if !letter && (i == 0 || !suffix) {
			return false
		}
	}
	return true
}

// UserDBRequest holds a Varlink call envelope with parameters left as raw JSON
// for method-specific validation.
type UserDBRequest struct {
	Method     string
	Parameters map[string]json.RawMessage
	More       bool
	Oneway     bool
}

// Clear zeroes and removes the raw parameter values and resets the envelope.
func (r *UserDBRequest) Clear() {
	if r == nil {
		return
	}
	for key, value := range r.Parameters {
		clear(value)
		delete(r.Parameters, key)
	}
	*r = UserDBRequest{}
}

// ReadRequest preserves buffered subsequent messages on persistent connections.
func (p UserDBProfile) ReadRequest(reader *bufio.Reader) (*UserDBRequest, error) {
	if reader == nil {
		return nil, errors.New("userdb reader is nil")
	}
	if registered, err := UserDBProfileByID(p.id); err != nil || registered != p {
		return nil, errors.New("invalid userdb profile")
	}
	body, err := readUserDBFrame(reader)
	defer clear(body)
	if err != nil {
		return nil, err
	}
	message, terminated := bytes.CutSuffix(body, []byte{0})
	if !terminated {
		return nil, io.ErrUnexpectedEOF
	}
	return ParseUserDBRequest(message)
}

func readUserDBFrame(reader *bufio.Reader) ([]byte, error) {
	var body []byte
	for {
		part, err := reader.ReadSlice(0)
		if len(part) > UserDBMaxRequest-len(body) {
			return body, errors.New("userdb request exceeds framing budget")
		}
		body = append(body, part...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err == nil {
			return body, nil
		}
		switch {
		case errors.Is(err, io.EOF) && len(body) != 0:
			return body, io.ErrUnexpectedEOF
		case errors.Is(err, io.EOF):
			return body, io.EOF
		case errors.Is(err, io.ErrUnexpectedEOF):
			return body, io.ErrUnexpectedEOF
		default:
			return body, fmt.Errorf("read userdb request frame: %w", err)
		}
	}
}

// ParseUserDBRequest validates one bounded Varlink JSON call without its NUL
// terminator. It rejects duplicate envelope or parameter keys and conflicting
// flags, but does not validate method-specific parameters.
func ParseUserDBRequest(body []byte) (*UserDBRequest, error) {
	if len(body) >= UserDBMaxRequest || !utf8.Valid(body) || !userDBUnicode(body) {
		return nil, errors.New("invalid userdb JSON frame")
	}
	envelope, err := userDBObject(body)
	if err != nil {
		return nil, err
	}
	request := &UserDBRequest{}
	for key, raw := range envelope {
		switch key {
		case "method":
			err = json.Unmarshal(raw, &request.Method)
			if err == nil {
				err = validateUserDBMethod(request.Method)
			}
		case "parameters":
			request.Parameters, err = userDBObject(raw)
		case "more":
			err = userDBBool(raw, &request.More)
		case "oneway":
			err = userDBBool(raw, &request.Oneway)
		default:
			err = fmt.Errorf("unsupported userdb envelope field %q", key)
		}
		if err != nil {
			request.Clear()
			return nil, err
		}
	}
	if request.Method == "" || request.More && request.Oneway {
		request.Clear()
		return nil, errors.New("invalid userdb method or request flags")
	}
	return request, nil
}

func validateUserDBMethod(method string) error {
	if method == "" || !UserDBValidText(method) {
		return errors.New("invalid userdb method")
	}
	return nil
}

// encoding/json replaces unpaired UTF-16 escapes; identity selectors must not
// acquire an unintended spelling through that replacement.
func userDBUnicode(body []byte) bool {
	for i := 0; i < len(body); i++ {
		if body[i] != '\\' {
			continue
		}
		i++
		if i == len(body) {
			return false
		}
		if body[i] != 'u' {
			continue
		}
		units, ok := userDBUnicodeEscape(body[i+1:])
		if !ok {
			return false
		}
		i += units
	}
	return true
}

func parseHex16(raw []byte) (uint16, bool) {
	if len(raw) < 4 {
		return 0, false
	}
	var value uint16
	for i := range 4 {
		c := raw[i]
		var nibble uint16
		switch {
		case c >= '0' && c <= '9':
			nibble = uint16(c - '0')
		case c >= 'a' && c <= 'f':
			nibble = uint16(c-'a') + 10
		case c >= 'A' && c <= 'F':
			nibble = uint16(c-'A') + 10
		default:
			return 0, false
		}
		value = value<<4 | nibble
	}
	return value, true
}

func userDBUnicodeEscape(body []byte) (int, bool) {
	value, ok := parseHex16(body)
	switch {
	case !ok || value >= utf16LowSurrogateMin && value <= utf16LowSurrogateMax:
		return 0, false
	case value < utf16HighSurrogateMin || value > utf16HighSurrogateMax:
		return 4, true
	case len(body) < 10 || body[4] != '\\' || body[5] != 'u':
		return 0, false
	}
	low, ok := parseHex16(body[6:10])
	return 10, ok && low >= utf16LowSurrogateMin && low <= utf16LowSurrogateMax
}

func userDBBool(raw []byte, target *bool) error {
	switch string(raw) {
	case "true":
		*target = true
	case "false":
		*target = false
	default:
		return errors.New("userdb flag must be boolean")
	}
	return nil
}

func userDBObject(body []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("userdb JSON value must be an object")
	}
	result := make(map[string]json.RawMessage, userDBDefaultObjectCap)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, fmt.Errorf("read userdb object key: %w", err)
		}
		key, ok := token.(string)
		if !ok {
			return nil, errors.New("invalid userdb object key")
		}
		if _, exists := result[key]; exists {
			return nil, fmt.Errorf("duplicate userdb field %q", key)
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, fmt.Errorf("read userdb object field: %w", err)
		}
		result[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, fmt.Errorf("read userdb object terminator: %w", err)
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing userdb JSON value")
	}
	return result, nil
}
