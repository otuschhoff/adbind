package sssdifp

import (
	"math"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/godbus/dbus/v5"
)

type object struct {
	kind, domain string
	id           uint32
}

const (
	maxPathBytes = 4096
	maxNameBytes = 1024
	maxDomains   = 128
	hexDigits    = "0123456789abcdef"
)

func escape(value string) string {
	if value == "" {
		return "_"
	}
	var out strings.Builder
	out.Grow(len(value))
	for i := range len(value) {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			out.WriteByte(c)
		} else {
			out.WriteByte('_')
			out.WriteByte(hexDigits[c>>4])
			out.WriteByte(hexDigits[c&0x0f])
		}
	}
	return out.String()
}

func fromHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func unescape(value string) (string, error) {
	if value == "_" {
		return "", nil
	}
	var out strings.Builder
	out.Grow(len(value))
	for i := 0; i < len(value); i++ {
		if value[i] != '_' {
			out.WriteByte(value[i])
			continue
		}
		if i+2 >= len(value) {
			return "", dbusError("InvalidArgs", "malformed InfoPipe path escape")
		}
		hi, okHi := fromHexNibble(value[i+1])
		lo, okLo := fromHexNibble(value[i+2])
		if !okHi || !okLo {
			return "", dbusError("InvalidArgs", "malformed InfoPipe path escape")
		}
		out.WriteByte(hi<<4 | lo)
		i += 2
	}
	text := out.String()
	if !utf8.ValidString(text) || strings.ContainsRune(text, 0) || escape(text) != value {
		return "", dbusError("InvalidArgs", "noncanonical InfoPipe path escape")
	}
	return text, nil
}

func userPath(domain string, id uint32) dbus.ObjectPath {
	return dbus.ObjectPath(string(Root) + "/Users/" + escape(domain) + "/" + strconv.FormatUint(uint64(id), 10))
}

func groupPath(domain string, id uint32) dbus.ObjectPath {
	return dbus.ObjectPath(string(Root) + "/Groups/" + escape(domain) + "/" + strconv.FormatUint(uint64(id), 10))
}

func domainPath(domain string) dbus.ObjectPath {
	return dbus.ObjectPath(string(Root) + "/Domains/" + escape(domain))
}

func parseObject(path dbus.ObjectPath) (object, error) {
	if path == Root {
		return object{kind: kindRoot}, nil
	}
	if len(path) > maxPathBytes || !strings.HasPrefix(string(path), string(Root)+"/") {
		return object{}, dbusError("UnknownObject", "unknown InfoPipe object")
	}
	parts := strings.Split(strings.TrimPrefix(string(path), string(Root)+"/"), "/")
	if len(parts) == 1 {
		switch parts[0] {
		case nodeUsers, nodeGroups, nodeDomains:
			return object{kind: parts[0]}, nil
		}
	}
	if len(parts) != 2 && len(parts) != 3 {
		return object{}, dbusError("UnknownObject", "unknown InfoPipe object")
	}
	domain, err := unescape(parts[1])
	if err != nil {
		return object{}, err
	}
	if domain == "" || len(domain) > maxNameBytes {
		return object{}, dbusError("InvalidArgs", "invalid InfoPipe domain path")
	}
	if parts[0] == nodeDomains && len(parts) == 2 {
		return object{kind: kindDomain, domain: domain}, nil
	}
	return parseIdentityObject(parts, domain)
}

func parseIdentityObject(parts []string, domain string) (object, error) {
	if len(parts) != 3 || (parts[0] != nodeUsers && parts[0] != nodeGroups) {
		return object{}, dbusError("UnknownObject", "unknown InfoPipe object")
	}
	n, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || n == 0 || n == math.MaxUint32 || strconv.FormatUint(n, 10) != parts[2] {
		return object{}, dbusError("InvalidArgs", "malformed InfoPipe numeric path")
	}
	kind := kindUser
	if parts[0] == nodeGroups {
		kind = kindGroup
	}
	return object{kind: kind, domain: domain, id: uint32(n)}, nil
}
