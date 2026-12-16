package dfs

import (
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf16"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
)

const (
	targetListHeaderBytes = 2
	maxUTF16ProbeOffset   = 8
	utf16UnitBytes        = 2
	uncMinParts           = 2
	dfsTargetListXMLNS    = "http://schemas.microsoft.com/dfs/2007/03/dfsTargetList"
)

// DecodeTargetList decodes an msDFS-TargetListv2 binary blob (UTF-16LE XML
// with an optional 2-byte or 8-byte header, or UTF-8 XML) or a plain UNC
// remoteServerName value into deduplicated [Target] entries.
func DecodeTargetList(raw []byte) []Target {
	if len(raw) == 0 {
		return nil
	}
	texts := candidateTargetTexts(raw)
	var out []Target
	seen := make(map[string]struct{})
	for _, text := range texts {
		collectTargetsFromText(text, &out, seen)
	}
	return out
}

// DecodeTargetPaths decodes an msDFS-TargetListv2 or remoteServerName value
// and returns its deduplicated UNC target path strings.
func DecodeTargetPaths(raw []byte) []string {
	targets := DecodeTargetList(raw)
	if len(targets) == 0 {
		return nil
	}
	paths := make([]string, len(targets))
	for i, target := range targets {
		paths[i] = target.Path
	}
	return paths
}

func candidateTargetTexts(raw []byte) []string {
	texts := make([]string, 0, 1+(maxUTF16ProbeOffset/utf16UnitBytes)+1)
	texts = append(texts, string(raw))
	for offset := 0; offset <= maxUTF16ProbeOffset && offset+1 < len(raw); offset += utf16UnitBytes {
		words := make([]uint16, 0, (len(raw)-offset)/utf16UnitBytes)
		for index := offset; index+1 < len(raw); index += utf16UnitBytes {
			words = append(words, binary.LittleEndian.Uint16(raw[index:index+utf16UnitBytes]))
		}
		texts = append(texts, string(utf16.Decode(words)))
	}
	return texts
}

func collectTargetsFromText(text string, out *[]Target, seen map[string]struct{}) {
	trimmed := strings.Trim(text, "\x00 \t\r\n")
	if strings.HasPrefix(trimmed, `\\`) {
		appendUniqueTarget(out, seen, newTarget(trimmed, "", "", 0))
	}
	start := strings.IndexByte(trimmed, '<')
	if start < 0 {
		return
	}
	decodeTargetXML(trimmed[start:], out, seen)
}

func decodeTargetXML(xmlText string, out *[]Target, seen map[string]struct{}) {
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

func appendUniqueTarget(out *[]Target, seen map[string]struct{}, target Target) {
	key := strings.ToLower(target.Path)
	if _, exists := seen[key]; exists {
		return
	}
	seen[key] = struct{}{}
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
		if !strings.HasPrefix(p, `\\`) {
			return nil, fmt.Errorf("%w: DFS target %q must be a UNC path", ErrMalformed, target.Path)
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
	words := utf16.Encode([]rune(string(xmlBytes)))
	out := make([]byte, targetListHeaderBytes+len(words)*utf16UnitBytes)
	out[0] = 0x02
	for i, w := range words {
		binary.LittleEndian.PutUint16(out[targetListHeaderBytes+i*utf16UnitBytes:], w)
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
