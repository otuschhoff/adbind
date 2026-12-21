package windowsjoin

import (
	"encoding/xml"
	"errors"
	"io"
	"strconv"
	"strings"
)

const (
	maxReplMetadataValues     = 128
	maxReplMetadataValueBytes = 16384
	maxReplMetadataTotalBytes = 1 << 20
	maxReplAttrNameLen        = 128
)

// AD updates replicated lastLogonTimestamp on first authentication. Accept an
// advance only with exhaustive metadata from the same protected object read.
func confirmAuthenticationAdvance(before, after string, values []string) error {
	fail := errors.New("account version advance is not exclusively proven authentication metadata")
	if !decimalVersion(before) || !decimalVersion(after) || len(values) == 0 || len(values) > maxReplMetadataValues {
		return fail
	}
	old, err := strconv.ParseUint(before, 10, 64)
	if err != nil {
		return fail
	}
	current, err := strconv.ParseUint(after, 10, 64)
	if err != nil || current <= old || !authenticationMetadataOnly(old, current, values) {
		return fail
	}
	return nil
}

func authenticationMetadataOnly(old, current uint64, values []string) bool {
	seen := make(map[string]bool, len(values))
	var maximum uint64
	total := 0
	for _, value := range values {
		total += len(value)
		if len(value) > maxReplMetadataValueBytes || total > maxReplMetadataTotalBytes {
			return false
		}
		name, local, err := parseReplicationMetadata(value)
		name = strings.ToLower(name)
		if err != nil || seen[name] || local > current {
			return false
		}
		seen[name] = true
		maximum = max(maximum, local)
		if local > old && name != "lastlogontimestamp" {
			return false
		}
	}
	return maximum == current && seen["lastlogontimestamp"]
}

func parseReplicationMetadata(value string) (string, uint64, error) {
	fail := errors.New("replication metadata XML is malformed or ambiguous")
	decoder := xml.NewDecoder(strings.NewReader(strings.TrimRight(value, "\x00")))
	metadata := replicationMetadata{fields: make(map[string]string, 8)}
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || !metadata.consume(token) {
			return "", 0, fail
		}
	}
	name, version := metadata.fields["pszAttributeName"], metadata.fields["usnLocalChange"]
	if !metadata.root || !metadata.closed || len(name) == 0 || len(name) > maxReplAttrNameLen || !decimalVersion(version) {
		return "", 0, fail
	}
	if !validReplicationAttribute(name) {
		return "", 0, fail
	}
	local, err := strconv.ParseUint(version, 10, 64)
	if err != nil {
		return "", 0, fail
	}
	return name, local, nil
}

type replicationMetadata struct {
	root, closed bool
	field        string
	text         strings.Builder
	fields       map[string]string
}

func (m *replicationMetadata) consume(token xml.Token) bool {
	switch item := token.(type) {
	case xml.StartElement:
		return m.start(item)
	case xml.EndElement:
		if m.field == "" {
			m.closed = true
		} else {
			m.fields[m.field] = m.text.String()
			m.field = ""
		}
	case xml.CharData:
		if m.field == "" {
			return strings.TrimSpace(string(item)) == ""
		}
		m.text.Write(item)
	default:
		return false
	}
	return true
}

func (m *replicationMetadata) start(item xml.StartElement) bool {
	if m.closed || item.Name.Space != "" || len(item.Attr) != 0 {
		return false
	}
	if !m.root {
		m.root = item.Name.Local == "DS_REPL_ATTR_META_DATA"
		return m.root
	}
	if m.field != "" {
		return false
	}
	if _, duplicate := m.fields[item.Name.Local]; duplicate {
		return false
	}
	m.field = item.Name.Local
	m.text.Reset()
	return true
}

func validReplicationAttribute(name string) bool {
	for _, char := range name {
		switch {
		case char >= 'A' && char <= 'Z', char >= 'a' && char <= 'z', char >= '0' && char <= '9', char == '-':
		default:
			return false
		}
	}
	return true
}
