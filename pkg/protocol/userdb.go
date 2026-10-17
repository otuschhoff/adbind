package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	UserDBInterface     = "io.systemd.UserDatabase"
	UserDBCoreInterface = "org.varlink.service"
	UserDBService       = "io.adbind.UserDatabase"
	UserDBMaxRequest    = 8192
	UserDBMaxResponse   = 512 << 10
	UserDBMaxString     = 1024
)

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

type UserDBProfile struct{ id, clientABI, version string }

var userDBProfiles = []UserDBProfile{
	{"ubuntu2404-amd64", "amd64", "255.4-1ubuntu8.17"},
	{"debian12-amd64", "amd64", "252.39-1~deb12u2"},
	{"debian13-amd64", "amd64", "257.13-1~deb13u1"},
	{"leap16-amd64", "amd64", "257.13-160000.4.1"},
	{"fedora44-amd64", "amd64", "259.9-1.fc44"},
	{"debian12-i386", "i386", "252.39-1~deb12u2"},
}

func UserDBProfiles() []UserDBProfile { return append([]UserDBProfile(nil), userDBProfiles...) }
func UserDBProfileByID(id string) (UserDBProfile, error) {
	for _, profile := range userDBProfiles {
		if profile.id == id {
			return profile, nil
		}
	}
	return UserDBProfile{}, fmt.Errorf("unknown userdb profile %q", id)
}
func (p UserDBProfile) ID() string        { return p.id }
func (p UserDBProfile) ClientABI() string { return p.clientABI }
func (p UserDBProfile) Version() string   { return p.version }

// The frozen 259 worker accepts numeric null as omission; older workers reject
// it despite their nullable IDL declarations. Name null remains invalid.
func (p UserDBProfile) NumericNullAsOmitted() bool { return p.id == "fedora44-amd64" }

func UserDBValidText(value string) bool {
	return len(value) <= UserDBMaxString && utf8.ValidString(value) &&
		!strings.ContainsFunc(value, unicode.IsControl)
}

func UserDBValidService(value string) bool {
	if !strings.HasPrefix(value, "io.adbind.") || len(value) > 96 {
		return false
	}
	for _, part := range strings.Split(value, ".") {
		if part == "" {
			return false
		}
		for i, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || i > 0 && (c >= '0' && c <= '9' || c == '_')) {
				return false
			}
		}
	}
	return true
}

type UserDBRequest struct {
	Method     string
	Parameters map[string]json.RawMessage
	More       bool
	Oneway     bool
}

func (r *UserDBRequest) Clear() {
	for key, value := range r.Parameters {
		clear(value)
		delete(r.Parameters, key)
	}
	*r = UserDBRequest{}
}

// ReadRequest preserves buffered subsequent messages on persistent connections.
func (p UserDBProfile) ReadRequest(reader *bufio.Reader) (*UserDBRequest, error) {
	var body []byte
	for {
		part, err := reader.ReadSlice(0)
		if len(part) > UserDBMaxRequest-len(body) {
			return nil, errors.New("userdb request exceeds framing budget")
		}
		body = append(body, part...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			if err == io.EOF && len(body) != 0 {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		defer clear(body)
		return ParseUserDBRequest(body[:len(body)-1])
	}
}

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
			if err == nil && (request.Method == "" || !UserDBValidText(request.Method)) {
				err = errors.New("invalid userdb method")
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
		if len(body)-i < 5 {
			return false
		}
		value, err := strconv.ParseUint(string(body[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if value >= 0xdc00 && value <= 0xdfff {
			return false
		}
		if value < 0xd800 || value > 0xdbff {
			continue
		}
		if len(body)-i < 7 || body[i+1] != '\\' || body[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(body[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}

func userDBBool(raw []byte, target *bool) error {
	if !bytes.Equal(raw, []byte("true")) && !bytes.Equal(raw, []byte("false")) {
		return errors.New("userdb flag must be boolean")
	}
	return json.Unmarshal(raw, target)
}

func userDBObject(body []byte) (map[string]json.RawMessage, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("userdb JSON value must be an object")
	}
	result := make(map[string]json.RawMessage)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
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
			return nil, err
		}
		result[key] = value
	}
	if _, err := decoder.Token(); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("trailing userdb JSON value")
	}
	return result, nil
}
