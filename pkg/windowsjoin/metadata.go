package windowsjoin

import (
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
)

// AD updates replicated lastLogonTimestamp on first authentication. Accept an
// advance only with exhaustive metadata from the same protected object read.
func confirmAuthenticationAdvance(before, after string, values []string) error {
	fail := errors.New("account version advance is not exclusively proven authentication metadata")
	if !decimalVersion(before) || !decimalVersion(after) || len(values) == 0 || len(values) > 128 {
		return fail
	}
	old, err := strconv.ParseUint(before, 10, 64)
	if err != nil {
		return fail
	}
	current, err := strconv.ParseUint(after, 10, 64)
	if err != nil || current <= old {
		return fail
	}
	seen := make(map[string]bool)
	var maximum uint64
	total := 0
	for _, value := range values {
		total += len(value)
		if len(value) > 16384 || total > 1048576 {
			return fail
		}
		name, local, err := parseReplicationMetadata(value)
		name = strings.ToLower(name)
		if err != nil || seen[name] || local > current {
			return fail
		}
		seen[name] = true
		if local > maximum {
			maximum = local
		}
		if local > old && name != "lastlogontimestamp" {
			return fail
		}
	}
	if maximum != current || !seen["lastlogontimestamp"] {
		return fail
	}
	return nil
}

func parseReplicationMetadata(value string) (string, uint64, error) {
	fail := errors.New("replication metadata XML is malformed or ambiguous")
	decoder := xml.NewDecoder(strings.NewReader(strings.TrimRight(value, "\x00")))
	var root bool
	var closed bool
	var field string
	var text strings.Builder
	fields := make(map[string]string)
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", 0, fail
		}
		switch item := token.(type) {
		case xml.StartElement:
			if closed || item.Name.Space != "" || len(item.Attr) != 0 {
				return "", 0, fail
			}
			if !root {
				if item.Name.Local != "DS_REPL_ATTR_META_DATA" {
					return "", 0, fail
				}
				root = true
			} else {
				if field != "" {
					return "", 0, fail
				}
				if _, duplicate := fields[item.Name.Local]; duplicate {
					return "", 0, fail
				}
				field = item.Name.Local
				text.Reset()
			}
		case xml.EndElement:
			if field != "" {
				fields[field] = text.String()
				field = ""
			} else {
				closed = true
			}
		case xml.CharData:
			if field == "" {
				if strings.TrimSpace(string(item)) != "" {
					return "", 0, fail
				}
			} else {
				text.Write(item)
			}
		default:
			return "", 0, fail
		}
	}
	name, version := fields["pszAttributeName"], fields["usnLocalChange"]
	if !root || !closed || len(name) == 0 || len(name) > 128 || !decimalVersion(version) {
		return "", 0, fail
	}
	for _, char := range name {
		if char < 'A' || char > 'Z' && char < 'a' || char > 'z' {
			if char != '-' && (char < '0' || char > '9') {
				return "", 0, fail
			}
		}
	}
	local, err := strconv.ParseUint(version, 10, 64)
	if err != nil {
		return "", 0, fail
	}
	return name, local, nil
}
