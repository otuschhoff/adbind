package stracedecode

import (
	"bytes"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/fatih/color"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func collectComparablePackets(meta traceMetadata, packets []stracePacket, filter rangeFilter[int], cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool) []comparePacket {
	var out []comparePacket
	var stream comparisonStream
	var validPacketNum int

	for i := 0; i < len(packets); i++ {
		pkt := packets[i]
		data, next, ok := comparablePayload(packets, i, filterText)
		i = next
		if !ok {
			continue
		}
		data, next, ok = stream.classify(meta, packets, i, pkt.op, data, waitForFirstWrite)
		i = next
		if !ok || (len(cmdFilter) != 0 && !cmdFilter[stream.cmd]) {
			continue
		}
		// Increment valid packet counter BEFORE filter check
		validPacketNum++

		// Apply packet filter as the final gate
		if !filter.allows(validPacketNum) {
			continue
		}

		cmdName := stream.packetCommandName(meta, pkt.op, data)
		out = append(out, comparePacket{
			meta:      meta,
			op:        pkt.op,
			data:      data,
			line:      pkt.line,
			cmd:       stream.cmd,
			cmdName:   cmdName,
			length:    len(data),
			packetNum: validPacketNum,
			redact:    sensitiveCommand(meta, stream.cmd, cmdName),
		})
	}

	return out
}

func comparablePayload(packets []stracePacket, index int, filterText bool) ([]byte, int, bool) {
	pkt := packets[index]
	data := pkt.data
	if pkt.op == dirRead && (isELFMagic(data) ||
		(filterText && isTextLikeData(data) && !isValidWinbindResponse(data))) {
		return nil, index, false
	}
	declaredLen, ok := packetDeclaredLength(data)
	if !ok || int(declaredLen) <= len(data) {
		return data, index, true
	}
	data, until := appendFollowingPackets(packets, index, int(declaredLen))
	if pkt.op == dirWrite && len(data) != int(declaredLen) {
		return nil, index, false
	}
	return data, max(index, until), true
}

type comparisonStream struct {
	lastWriteWasELF bool
	foundFirstWrite bool
	cmd             uint32
	cmdName         string
}

func (s *comparisonStream) classify(meta traceMetadata, packets []stracePacket, index int, op string, data []byte, waitForFirstWrite bool) ([]byte, int, bool) {
	if op != dirWrite {
		if s.lastWriteWasELF {
			s.lastWriteWasELF = false
			return nil, index, false
		}
		return data, index, (!waitForFirstWrite || s.foundFirstWrite) && !isEmptyRead(data)
	}
	s.foundFirstWrite = true
	s.lastWriteWasELF = isELFMagic(data)
	if s.lastWriteWasELF {
		return nil, index, false
	}
	req, err := protocol.ParseRequest(data)
	if err != nil {
		return nil, index, false
	}
	if merged, until := appendRequestSideband(meta, packets, index, data, req); until > index {
		data, index = merged, until
	}
	s.cmd = req.Cmd
	s.cmdName = commandNameForRequest(meta, req, data)
	return data, index, true
}

func (s *comparisonStream) packetCommandName(meta traceMetadata, op string, data []byte) string {
	if op == dirWrite {
		if req, err := protocol.ParseRequest(data); err == nil {
			return commandNameForRequest(meta, req, data)
		}
		return commandName(s.cmd)
	}
	if s.cmdName == "" {
		return commandNameForResponse(meta, s.cmd, nil)
	}
	return s.cmdName
}

func (r *reportOutput) printPacketComparison(seq int, ref comparePacket, target comparePacket) {
	r.printf("\npacket %d: ref=%d target=%d\n", seq, ref.packetNum, target.packetNum)
	refCmd := fmt.Sprintf("%d (%s)", ref.cmd, ref.cmdName)
	targetCmd := fmt.Sprintf("%d (%s)", target.cmd, target.cmdName)
	dataDiff := !bytes.Equal(ref.data, target.data)
	pidOnlyDataDiff := isPIDOnlyDataDiff(ref, target)

	r.printCompareAttribute("op", ref.op, target.op, false)
	r.printCompareAttribute("len", strconv.Itoa(ref.length), strconv.Itoa(target.length), false)
	r.printCompareAttribute("cmd", refCmd, targetCmd, false)
	r.printCompareAttribute("line", strconv.Itoa(ref.line), strconv.Itoa(target.line), false)
	if ref.redact || target.redact || sensitiveCommand(ref.meta, ref.cmd, ref.cmdName) || sensitiveCommand(target.meta, target.cmd, target.cmdName) {
		r.println("  credential-bearing or unclassified packet payloads redacted")
		return
	}
	r.printCompareDataField(ref.data, target.data, pidOnlyDataDiff)
	if dataDiff && !pidOnlyDataDiff {
		r.printDataAttributeDiffs(ref, target)
	}
}

func (r *reportOutput) printCompareAttribute(name string, refVal string, targetVal string, isPIDOnly bool) {
	label := fmt.Sprintf("  %-6s ", name)
	if refVal == targetVal {
		grey := color.New(color.FgHiBlack)
		r.printf("%sval=%s\n", label, grey.Sprint(refVal))
		return
	}
	if name == "line" {
		r.printf("%sref=%s\n", label, refVal)
		r.printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetVal)
		return
	}
	if isPIDOnly && name == "pid" {
		// For PID-only diffs, underline the bytes but keep them grey
		greyUnderline := color.New(color.FgHiBlack, color.Underline)
		r.printf("%sref=%s\n", label, greyUnderline.Sprint(refVal))
		r.printf("%stgt=%s\n", strings.Repeat(" ", len(label)), greyUnderline.Sprint(targetVal))
	} else {
		// For other diffs, use red+bold+underline for differing chars, grey for matching
		refStyled, targetStyled := highlightDiffValues(refVal, targetVal)
		r.printf("%sref=%s\n", label, refStyled)
		r.printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetStyled)
	}
}

func highlightDiffValues(refVal string, targetVal string) (string, string) {
	base := color.New(color.FgHiBlack)
	diff := color.New(color.Bold, color.Underline, color.FgRed)

	var refBuf strings.Builder
	var targetBuf strings.Builder
	for i := range max(len(refVal), len(targetVal)) {
		haveRef := i < len(refVal)
		haveTarget := i < len(targetVal)
		style := diff
		if haveRef && haveTarget && refVal[i] == targetVal[i] {
			style = base
		}
		if haveRef {
			refBuf.WriteString(style.Sprintf("%c", refVal[i]))
		}
		if haveTarget {
			targetBuf.WriteString(style.Sprintf("%c", targetVal[i]))
		}
	}

	return refBuf.String(), targetBuf.String()
}

func (r *reportOutput) printCompareDataField(refData []byte, targetData []byte, pidOnly bool) {
	label := fmt.Sprintf("  %-6s ", "data")
	refPreview := formatBytesPreview(refData, reqDataPreviewBytes)
	targetPreview := formatBytesPreview(targetData, reqDataPreviewBytes)
	if refPreview == targetPreview {
		grey := color.New(color.FgHiBlack)
		r.printf("%sval=%s\n", label, grey.Sprint(refPreview))
		return
	}
	if pidOnly {
		refStyled, targetStyled := highlightPIDHexBytes(refData, targetData, reqDataPreviewBytes)
		r.printf("%sref=%s\n", label, refStyled)
		r.printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetStyled)
		return
	}
	refStyled, targetStyled := highlightHexByteDiff(refData, targetData, reqDataPreviewBytes)
	r.printf("%sref=%s\n", label, refStyled)
	r.printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetStyled)
}

func highlightPIDHexBytes(refData []byte, targetData []byte, limit int) (string, string) {
	ref := refData
	target := targetData
	if len(ref) > limit {
		ref = ref[:limit]
	}
	if len(target) > limit {
		target = target[:limit]
	}

	base := color.New(color.FgHiBlack)
	pidStyle := color.New(color.FgHiBlack, color.Underline)

	var refBuf strings.Builder
	var targetBuf strings.Builder
	for i := range max(len(ref), len(target)) {
		style := base
		if i >= reqOffPid && i < reqOffFlags {
			style = pidStyle
		}
		if i < len(ref) {
			refBuf.WriteString(style.Sprint(fmt.Sprintf("%02x", ref[i])))
		}
		if i < len(target) {
			targetBuf.WriteString(style.Sprint(fmt.Sprintf("%02x", target[i])))
		}
	}
	return refBuf.String(), targetBuf.String()
}

func highlightHexByteDiff(refData []byte, targetData []byte, limit int) (string, string) {
	ref := refData
	target := targetData
	if len(ref) > limit {
		ref = ref[:limit]
	}
	if len(target) > limit {
		target = target[:limit]
	}

	base := color.New(color.FgHiBlack)
	diff := color.New(color.Bold, color.Underline, color.FgRed)

	var refBuf strings.Builder
	var targetBuf strings.Builder
	for i := range max(len(ref), len(target)) {
		haveRef := i < len(ref)
		haveTarget := i < len(target)
		style := diff
		if haveRef && haveTarget && ref[i] == target[i] {
			style = base
		}
		if haveRef {
			refBuf.WriteString(style.Sprint(fmt.Sprintf("%02x", ref[i])))
		}
		if haveTarget {
			targetBuf.WriteString(style.Sprint(fmt.Sprintf("%02x", target[i])))
		}
	}
	return refBuf.String(), targetBuf.String()
}

func isPIDOnlyDataDiff(ref comparePacket, target comparePacket) bool {
	if ref.op != dirWrite || target.op != dirWrite {
		return false
	}
	if len(ref.data) != len(target.data) {
		return false
	}
	if len(ref.data) < reqOffFlags {
		return false
	}
	pidDiff := false
	for i := 0; i < len(ref.data); i++ {
		if ref.data[i] == target.data[i] {
			continue
		}
		if i >= reqOffPid && i < reqOffFlags {
			pidDiff = true
			continue
		}
		return false
	}
	return pidDiff
}

func (r *reportOutput) printDataAttributeDiffs(ref comparePacket, target comparePacket) {
	var refAttrs map[string]string
	var targetAttrs map[string]string
	if ref.op == dirWrite {
		refAttrs = extractRequestAttributes(ref.meta, ref.data, false)
		targetAttrs = extractRequestAttributes(target.meta, target.data, false)
	} else {
		refAttrs = extractResponseAttributesForCmd(ref.meta, ref.data, ref.cmd, ref.cmdName)
		targetAttrs = extractResponseAttributesForCmd(target.meta, target.data, target.cmd, target.cmdName)
	}
	if len(refAttrs) == 0 && len(targetAttrs) == 0 {
		return
	}

	keys := collectAttributeKeys(refAttrs, targetAttrs)
	if len(keys) == 0 {
		return
	}

	// Check if only PID differs
	isPIDOnlyDiff := isPIDOnlyDifference(refAttrs, targetAttrs, keys)

	r.printf("  data-diff:\n")
	for _, key := range keys {
		refVal, targetVal, ok := attributeDiff(refAttrs, targetAttrs, key)
		if !ok {
			continue
		}
		r.printCompareAttribute(key, refVal, targetVal, isPIDOnlyDiff)
	}
}

func splitResponsePayload(data []byte) ([]byte, []byte) {
	if len(data) < respHeaderSize {
		return nil, nil
	}
	dataEnd := min(respHeaderSize+respDataSize, len(data))
	payload := data[respHeaderSize:dataEnd]
	var extra []byte
	if len(data) > respHeaderSize+respDataSize {
		extra = data[respHeaderSize+respDataSize:]
	}
	return payload, extra
}

func (r *reportOutput) printByteDiffView(label string, ref []byte, live []byte) {
	maxLen := max(len(live), len(ref))
	if maxLen == 0 {
		r.printf("  %s differences: none\n", label)
		return
	}
	found := false
	for i := range maxLen {
		if i < len(ref) && i < len(live) && ref[i] == live[i] {
			continue
		}
		if !found {
			r.printf("  %s differences:\n", label)
			r.printf("    offset  ref  live\n")
			r.printf("    ------  ---  ----\n")
			found = true
		}
		refStr := "--"
		liveStr := "--"
		if i < len(ref) {
			refStr = fmt.Sprintf("0x%02x", ref[i])
		}
		if i < len(live) {
			liveStr = fmt.Sprintf("0x%02x", live[i])
		}
		r.printf("    %6d  %4s %4s\n", i, refStr, liveStr)
	}
	if !found {
		r.printf("  %s differences: none\n", label)
	}
}

func isPIDOnlyDifference(refAttrs map[string]string, targetAttrs map[string]string, keys []string) bool {
	for _, key := range keys {
		// Skip the pid key itself
		if key == "pid" {
			continue
		}
		refVal, refOk := refAttrs[key]
		targetVal, targetOk := targetAttrs[key]
		// If any other key differs, it's not PID-only
		if refOk != targetOk || (refOk && refVal != targetVal) {
			return false
		}
	}
	// All non-PID keys are the same, so if PID differs it's PID-only
	return refAttrs["pid"] != targetAttrs["pid"]
}

func collectAttributeKeys(refAttrs map[string]string, targetAttrs map[string]string) []string {
	keySet := make(map[string]struct{})
	for key := range refAttrs {
		keySet[key] = struct{}{}
	}
	for key := range targetAttrs {
		keySet[key] = struct{}{}
	}
	if len(keySet) == 0 {
		return nil
	}
	keys := make([]string, 0, len(keySet))
	for key := range keySet {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func attributeDiff(refAttrs map[string]string, targetAttrs map[string]string, key string) (string, string, bool) {
	if key == "pid" {
		return "", "", false
	}
	refVal, refOk := refAttrs[key]
	targetVal, targetOk := targetAttrs[key]
	if !refOk {
		refVal = "<missing>"
	}
	if !targetOk {
		targetVal = "<missing>"
	}
	if refVal == targetVal {
		return "", "", false
	}
	return refVal, targetVal, true
}
