package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

type trustDomEntry struct {
	Domain    string
	DNSDomain string
	SID       string
	TrustType string
	Inbound   string
	Outbound  string
	Forest    string
	Status    string
}

type checkMachAccEntry struct {
	RID            uint32
	SAMAccountName string
	Raw            string
}

func (e checkMachAccEntry) summary() string {
	if e.SAMAccountName != "" {
		if e.RID != 0 {
			return fmt.Sprintf("rid=%d samaccountname=%s", e.RID, formatString(e.SAMAccountName))
		}
		return fmt.Sprintf("samaccountname=%s", formatString(e.SAMAccountName))
	}
	if e.RID != 0 {
		return fmt.Sprintf("rid=%d", e.RID)
	}
	return formatString(e.Raw)
}

func parseCheckMachAccExtra(extra []byte) []checkMachAccEntry {
	lines := parseStringList(extra)
	if len(lines) == 0 {
		return nil
	}
	entries := make([]checkMachAccEntry, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		entry := checkMachAccEntry{Raw: line}
		parts := strings.Fields(line)
		if len(parts) == 0 {
			continue
		}
		if rid, err := strconv.ParseUint(parts[0], 10, 32); err == nil {
			entry.RID = uint32(rid)
			if len(parts) > 1 {
				entry.SAMAccountName = strings.Join(parts[1:], " ")
			}
		} else {
			entry.SAMAccountName = line
		}
		entries = append(entries, entry)
	}
	return entries
}

func extractCheckMachAccRID(req *protocol.WinbinddRequest, raw []byte) (uint32, bool) {
	if req == nil {
		return 0, false
	}
	if int(req.Length) > 0 && len(raw) > int(req.Length) {
		rids := parseRIDList(raw[int(req.Length):])
		if len(rids) > 0 {
			return rids[0], true
		}
	}
	if rid := binary.LittleEndian.Uint32(req.Data[:4]); rid > 0 {
		return rid, true
	}
	// Some traces place a full SID (including RID) in the request user payload.
	// Ignore large domain SID components and only accept plausible RID tails.
	if sid := extractCheckMachAccDomainSID(req); sid != "" {
		if parts := strings.Split(sid, "-"); len(parts) >= 8 {
			if rid, ok := extractRIDFromSID(sid); ok && rid <= 0x00FFFFFF {
				return rid, true
			}
		}
	}
	return 0, false
}

func extractCheckMachAccDomainSID(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}

	candidates := []string{
		strings.TrimSpace(protocol.ExtractString(req.Agent[40:])),
		strings.TrimSpace(extractFieldValue(req.AgentExtra[:], 40)),
		strings.TrimSpace(extractFieldValue(req.Agent[:], 32)),
		strings.TrimSpace(protocol.ExtractString(req.AgentExtra[:])),
		strings.TrimSpace(protocol.ExtractString(req.Agent[:])),
	}

	for _, candidate := range candidates {
		if candidate == "" || candidate == "wbinfo" {
			continue
		}
		if strings.HasPrefix(candidate, "S-") {
			return candidate
		}
	}

	for _, candidate := range candidates {
		if candidate == "" || candidate == "wbinfo" {
			continue
		}
		return candidate
	}

	return ""
}

func extractRIDFromSID(sid string) (uint32, bool) {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return 0, false
	}
	lastDash := strings.LastIndex(sid, "-")
	if lastDash <= 0 || lastDash == len(sid)-1 {
		return 0, false
	}
	v, err := strconv.ParseUint(sid[lastDash+1:], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func extractRIDFromWbinfoArgs(args []string) (uint32, bool) {
	if len(args) == 0 {
		return 0, false
	}
	for i := 0; i < len(args); i++ {
		arg := strings.TrimSpace(args[i])
		value := ""
		switch {
		case arg == "-R" || arg == "--lookup-rids" || arg == "--rid-to-name":
			if i+1 >= len(args) {
				return 0, false
			}
			value = strings.TrimSpace(args[i+1])
		case strings.HasPrefix(arg, "--lookup-rids="):
			value = strings.TrimSpace(strings.TrimPrefix(arg, "--lookup-rids="))
		case strings.HasPrefix(arg, "--rid-to-name="):
			value = strings.TrimSpace(strings.TrimPrefix(arg, "--rid-to-name="))
		default:
			continue
		}

		v, err := strconv.ParseUint(value, 10, 32)
		if err == nil {
			return uint32(v), true
		}
		if rid, ok := extractRIDFromSID(value); ok {
			return rid, true
		}
		return 0, false
	}
	return 0, false
}

func parseTrustDomEntries(data []byte) []trustDomEntry {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}
	lines := splitNonEmpty(string(trimmed), "\n")
	entries := make([]trustDomEntry, 0, len(lines))
	for _, line := range lines {
		parts := strings.Split(line, "\\")
		if len(parts) < 3 {
			continue
		}
		entry := trustDomEntry{}
		if len(parts) > 0 {
			entry.Domain = parts[0]
		}
		if len(parts) > 1 {
			entry.DNSDomain = parts[1]
		}
		if len(parts) > 2 {
			entry.SID = parts[2]
		}
		if len(parts) > 3 {
			entry.TrustType = parts[3]
		}
		if len(parts) > 4 {
			entry.Inbound = parts[4]
		}
		if len(parts) > 5 {
			entry.Outbound = parts[5]
		}
		if len(parts) > 6 {
			entry.Forest = parts[6]
		}
		if len(parts) > 7 {
			entry.Status = parts[7]
		}
		entries = append(entries, entry)
	}
	return entries
}

func parseGIDsFromExtra(extra []byte) ([]uint32, error) {
	if len(extra) == 0 {
		return nil, nil
	}
	if len(extra)%4 != 0 {
		return nil, fmt.Errorf("extra data length %d is not divisible by 4", len(extra))
	}
	gids := make([]uint32, 0, len(extra)/4)
	for offset := 0; offset < len(extra); offset += 4 {
		gids = append(gids, binary.LittleEndian.Uint32(extra[offset:offset+4]))
	}
	return gids, nil
}

func parseUint32ListLE(data []byte) []uint32 {
	if len(data) < 4 {
		return nil
	}
	count := len(data) / 4
	values := make([]uint32, 0, count)
	for offset := 0; offset+4 <= len(data); offset += 4 {
		values = append(values, binary.LittleEndian.Uint32(data[offset:offset+4]))
	}
	return values
}

func findNonZeroRegions(data []byte, startOffset int) []nonZeroRegion {
	if len(data) == 0 || startOffset >= len(data) {
		return nil
	}
	if startOffset < 0 {
		startOffset = 0
	}

	regions := make([]nonZeroRegion, 0, 8)
	inRegion := false
	regionStart := startOffset

	for i := startOffset; i < len(data); i++ {
		if data[i] != 0 {
			if !inRegion {
				inRegion = true
				regionStart = i
			}
			continue
		}
		if inRegion {
			regions = append(regions, nonZeroRegion{offset: regionStart, data: append([]byte(nil), data[regionStart:i]...)})
			inRegion = false
		}
	}

	if inRegion {
		regions = append(regions, nonZeroRegion{offset: regionStart, data: append([]byte(nil), data[regionStart:]...)})
	}

	return regions
}

func (r *reportOutput) printPamAuthDataNonZeroRegions(payload []byte) {
	regions := findNonZeroRegions(payload, 0)
	for _, region := range regions {
		if field, ok := pamAuthFieldForOffset(region.offset); ok {
			r.printf("  info: %s @%d len=%d %s\n", field.name, region.offset, len(region.data), describePamAuthFieldValue(payload, field))
			continue
		}
		r.printf("  info: auth.unknown @%d len=%d %s\n", region.offset, len(region.data), describePamAuthDataRegion(region.data))
	}
}

func describePamAuthDataRegion(data []byte) string {
	if len(data) == 0 {
		return "hex="
	}
	if isASCIITextRegion(data) {
		return fmt.Sprintf("text=%s", strconv.Quote(string(data)))
	}

	parts := []string{fmt.Sprintf("hex=%s", hex.EncodeToString(data))}
	if len(data)%4 == 0 && len(data) <= 64 {
		values := parseUint32ListLE(data)
		if len(values) > 0 {
			hexValues := make([]string, 0, len(values))
			for _, value := range values {
				hexValues = append(hexValues, fmt.Sprintf("0x%08X", value))
			}
			parts = append(parts, fmt.Sprintf("u32le=[%s]", strings.Join(hexValues, ", ")))
		}
	}
	if len(data) == 8 {
		parts = append(parts, fmt.Sprintf("u64le=0x%016X", binary.LittleEndian.Uint64(data)))
	}

	return strings.Join(parts, " ")
}

func isASCIITextRegion(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	for _, b := range data {
		if b == '\t' || b == '\n' || b == '\r' {
			continue
		}
		if b < 32 || b > 126 {
			return false
		}
	}
	return true
}

func extractTrailingNonZeroSuffix(payload []byte, startOffset int) (int, []byte) {
	if len(payload) == 0 || startOffset >= len(payload) {
		return 0, nil
	}
	if startOffset < 0 {
		startOffset = 0
	}

	lastNonZero := -1
	for i := len(payload) - 1; i >= startOffset; i-- {
		if payload[i] != 0 {
			lastNonZero = i
			break
		}
	}
	if lastNonZero < 0 {
		return 0, nil
	}

	start := lastNonZero
	for start >= startOffset && payload[start] != 0 {
		start--
	}
	start++

	rawLen := lastNonZero - start + 1
	alignedLen := ((rawLen + 3) / 4) * 4
	end := start + alignedLen
	if end > len(payload) {
		end = len(payload)
	}

	return start, payload[start:end]
}
