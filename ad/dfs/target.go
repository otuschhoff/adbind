package dfs

import (
	"bytes"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

const (
	targetListHeaderBytes = 2
	targetListVersion2    = 0x02
	utf16UnitBytes        = 2
	uncMinParts           = 2
	maxTargetListBytes    = 1 << 20
	bmpMaxRune            = 0xFFFF
	dfsTargetListXMLNS    = "http://schemas.microsoft.com/dfs/2007/03/dfsTargetList"
)

// DecodeTargetList decodes an msDFS-TargetListv2 binary blob (UTF-16LE XML
// with an optional 2-byte or 8-byte header, or UTF-8 XML) or a plain UNC
// remoteServerName value into deduplicated [Target] entries.
func DecodeTargetList(raw []byte) []Target {
	if len(raw) == 0 || len(raw) > maxTargetListBytes {
		return nil
	}

	// Fast path: plain UTF-8 UNC path without copying binary blobs to string.
	trimmedBytes := bytes.Trim(raw, "\x00 \t\r\n")
	if bytes.HasPrefix(trimmedBytes, []byte(`\\`)) {
		return []Target{newTarget(string(trimmedBytes), "", "", 0)}
	}

	var out []Target
	var seen map[string]struct{}

	// Fast path: UTF-8 XML (no NUL bytes from the first '<' onward).
	if start := bytes.IndexByte(trimmedBytes, '<'); start >= 0 && bytes.IndexByte(trimmedBytes[start:], 0) < 0 {
		decodeTargetXML(string(trimmedBytes[start:]), &out, &seen)
		if len(out) > 0 {
			return out
		}
	}

	// UTF-16LE path: locate the first '<' (0x3c, 0x00) at an even offset in a
	// single pass.
	if offset, ok := findUTF16LEXMLOffset(raw); ok {
		decodeTargetXML(decodeUTF16LE(raw[offset:]), &out, &seen)
	}
	return out
}

func findUTF16LEXMLOffset(raw []byte) (int, bool) {
	for idx := 0; idx+1 < len(raw); idx += utf16UnitBytes {
		if raw[idx] == '<' && raw[idx+1] == 0 {
			return idx, true
		}
	}
	return 0, false
}

func decodeUTF16LE(raw []byte) string {
	var b strings.Builder
	b.Grow(len(raw) / utf16UnitBytes)
	for i := 0; i+1 < len(raw); i += utf16UnitBytes {
		w := binary.LittleEndian.Uint16(raw[i : i+utf16UnitBytes])
		if w == 0 {
			continue
		}
		if utf16.IsSurrogate(rune(w)) && i+2*utf16UnitBytes <= len(raw) {
			w2 := binary.LittleEndian.Uint16(raw[i+utf16UnitBytes : i+2*utf16UnitBytes])
			if r := utf16.DecodeRune(rune(w), rune(w2)); r != unicode.ReplacementChar {
				b.WriteRune(r)
				i += utf16UnitBytes
				continue
			}
		}
		b.WriteRune(rune(w))
	}
	return b.String()
}

// DecodeTargetPaths decodes an msDFS-TargetListv2 or remoteServerName value
// and returns its deduplicated UNC target path strings.
func DecodeTargetPaths(raw []byte) []string {
	return targetPaths(DecodeTargetList(raw))
}

func decodeTargetXML(xmlText string, out *[]Target, seen *map[string]struct{}) {
	decoder := xml.NewDecoder(strings.NewReader(xmlText))
	for {
		token, err := decoder.Token()
		if err != nil {
			return
		}
		startEl, ok := token.(xml.StartElement)
		if !ok || !strings.EqualFold(startEl.Name.Local, "target") {
			continue
		}
		var rawPath string
		if err := decoder.DecodeElement(&rawPath, &startEl); err != nil {
			continue
		}
		rawPath = strings.TrimSpace(rawPath)
		if !strings.HasPrefix(rawPath, `\\`) {
			continue
		}
		state, prioClass, prioRank := extractTargetAttrs(startEl.Attr)
		appendUniqueTarget(out, seen, newTarget(rawPath, state, prioClass, prioRank))
	}
}

func extractTargetAttrs(attrs []xml.Attr) (string, string, int) {
	var state, prioClass string
	var prioRank int
	for _, attr := range attrs {
		switch strings.ToLower(attr.Name.Local) {
		case "state":
			state = strings.TrimSpace(attr.Value)
		case "priorityclass":
			prioClass = strings.TrimSpace(attr.Value)
		case "priorityrank":
			if parsed, err := strconv.Atoi(strings.TrimSpace(attr.Value)); err == nil {
				prioRank = parsed
			}
		}
	}
	return state, prioClass, prioRank
}

func newTarget(uncPath, state, prioClass string, prioRank int) Target {
	host, share, subPath := SplitUNC(uncPath)
	return Target{
		Path:          uncPath,
		Host:          host,
		Share:         share,
		SubPath:       subPath,
		State:         state,
		PriorityClass: prioClass,
		PriorityRank:  prioRank,
	}
}

func appendUniqueTarget(out *[]Target, seen *map[string]struct{}, target Target) {
	if *seen == nil {
		*seen = make(map[string]struct{}, 4)
	}
	key := strings.ToLower(target.Path)
	if _, exists := (*seen)[key]; exists {
		return
	}
	(*seen)[key] = struct{}{}
	*out = append(*out, target)
}

type dfsTargetListXML struct {
	XMLName xml.Name       `xml:"targets"`
	XMLNS   string         `xml:"xmlns,attr,omitempty"`
	Targets []dfsTargetXML `xml:"target"`
}

type dfsTargetXML struct {
	State         string `xml:"state,attr,omitempty"`
	PriorityClass string `xml:"priorityclass,attr,omitempty"`
	PriorityRank  string `xml:"priorityrank,attr,omitempty"`
	Path          string `xml:",chardata"`
}

// EncodeTargetList serializes targets into the [MS-DFSNM] msDFS-TargetListv2
// binary attribute format (2-byte version header + UTF-16LE XML payload).
func EncodeTargetList(targets []Target) ([]byte, error) {
	doc := dfsTargetListXML{
		XMLNS:   dfsTargetListXMLNS,
		Targets: make([]dfsTargetXML, 0, len(targets)),
	}
	for _, target := range targets {
		p := strings.TrimSpace(target.Path)
		host, share, _ := SplitUNC(p)
		if !strings.HasPrefix(p, `\\`) || host == "" || share == "" || strings.ContainsFunc(p, unicode.IsControl) {
			return nil, fmt.Errorf("%w: DFS target %q must be a valid UNC path (\\\\host\\share)", ErrMalformed, target.Path)
		}
		if strings.ContainsFunc(target.State, unicode.IsControl) || strings.ContainsFunc(target.PriorityClass, unicode.IsControl) {
			return nil, fmt.Errorf("%w: DFS target attributes must not contain control characters", ErrMalformed)
		}
		item := dfsTargetXML{
			State:         target.State,
			PriorityClass: target.PriorityClass,
			Path:          p,
		}
		if target.PriorityRank > 0 {
			item.PriorityRank = strconv.Itoa(target.PriorityRank)
		}
		doc.Targets = append(doc.Targets, item)
	}
	xmlBytes, err := xml.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("marshal DFS target list XML: %w", err)
	}
	out := make([]byte, targetListHeaderBytes, targetListHeaderBytes+len(xmlBytes)*utf16UnitBytes)
	out[0] = targetListVersion2
	for i := 0; i < len(xmlBytes); {
		r, size := utf8.DecodeRune(xmlBytes[i:])
		if r > bmpMaxRune {
			r1, r2 := utf16.EncodeRune(r)
			out = binary.LittleEndian.AppendUint16(out, uint16(r1)) //nolint:gosec // utf16.EncodeRune returns a 16-bit surrogate code unit.
			out = binary.LittleEndian.AppendUint16(out, uint16(r2)) //nolint:gosec // utf16.EncodeRune returns a 16-bit surrogate code unit.
		} else {
			out = binary.LittleEndian.AppendUint16(out, uint16(r)) //nolint:gosec // r is validated <= 0xFFFF (BMP) above.
		}
		i += size
	}
	return out, nil
}

// SplitPath splits a DFS link path or UNC path on "\" or "/", trimming
// leading/trailing slashes and empty components.
func SplitPath(value string) []string {
	trimmed := strings.Trim(strings.TrimSpace(value), `/\`)
	parts := strings.FieldsFunc(trimmed, func(r rune) bool { return r == '\\' || r == '/' })
	result := parts[:0]
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			result = append(result, part)
		}
	}
	return result
}

// SplitUNC splits a UNC path (for example "\\host\share\sub\dir") into
// (host, share, subPath). Returns empty strings if fewer than 2 components exist.
func SplitUNC(value string) (string, string, string) {
	parts := SplitPath(value)
	if len(parts) < uncMinParts {
		return "", "", ""
	}
	var subPath string
	if len(parts) > uncMinParts {
		subPath = strings.Join(parts[uncMinParts:], `\`)
	}
	return parts[0], parts[1], subPath
}

// NamespaceFromLinkDN extracts the parent namespace CN from an msDFS-Linkv2 DN
// (for example "CN=<guid>,CN=Projects,CN=Dfs-Configuration,CN=System,DC=..." -> "Projects").
func NamespaceFromLinkDN(linkDN string) string {
	parsed, err := adldap.ParseDN(strings.TrimSpace(linkDN))
	if err != nil {
		return ""
	}
	rdns := parsed.RDNs()
	if len(rdns) <= 1 || len(rdns[1].Attributes) == 0 {
		return ""
	}
	return strings.TrimSpace(rdns[1].Attributes[0].Value)
}
