package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fatih/color"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

const dcNameVariationLookupTimeout = 5 * time.Second

func (r *reportOutput) compareStrace(ctx context.Context, refPath string, targetPath string, filter rangeFilter[int], cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool) error {
	refArgs, refPackets, err := parseStrace(ctx, refPath)
	if err != nil {
		return err
	}

	targetArgs, targetPackets, err := parseStrace(ctx, targetPath)
	if err != nil {
		return err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("load trace %s: %w", targetPath, ctxErr)
	}

	if len(refArgs) > 0 {
		r.printInvocation("reference", refArgs)
	}
	if len(targetArgs) > 0 {
		r.printInvocation("target", targetArgs)
	}
	if r.err != nil {
		return r.err
	}

	refMeta := recordingMetadata(refArgs, refPackets)
	targetMeta := recordingMetadata(targetArgs, targetPackets)
	refComparable := collectComparablePackets(refMeta, refPackets, filter, cmdFilter, waitForFirstWrite, filterText)
	targetComparable := collectComparablePackets(targetMeta, targetPackets, filter, cmdFilter, waitForFirstWrite, filterText)

	r.printf("reference packets: %d\n", len(refComparable))
	r.printf("target packets: %d\n", len(targetComparable))

	compareCount := min(len(targetComparable), len(refComparable))

	for i, ref := range refComparable {
		if i >= len(targetComparable) || r.err != nil {
			break
		}
		r.printPacketComparison(i+1, ref, targetComparable[i])
	}

	if len(refComparable) > compareCount {
		r.printf("\nextra reference packets: %d\n", len(refComparable)-compareCount)
		r.printPacketSummaryList("ref", refComparable[compareCount:])
	}
	if len(targetComparable) > compareCount {
		r.printf("\nextra target packets: %d\n", len(targetComparable)-compareCount)
		r.printPacketSummaryList("target", targetComparable[compareCount:])
	}

	return r.err
}

// liveTest sends requests from a strace to the live winbind pipe and compares responses
func (r *reportOutput) liveTest(ctx context.Context, options replayOptions, refPath string, filter rangeFilter[int], cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool, ignoreCmdMismatch rangeFilter[uint32]) error {
	return r.liveTestWithDial(ctx, options, refPath, filter, cmdFilter, waitForFirstWrite, filterText, ignoreCmdMismatch, (&net.Dialer{}).DialContext)
}

func (r *reportOutput) liveTestWithDial(ctx context.Context, options replayOptions, refPath string, filter rangeFilter[int], cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool, ignoreCmdMismatch rangeFilter[uint32], dial func(context.Context, string, string) (net.Conn, error)) (resultErr error) {
	defer func() {
		if resultErr == nil && r.err != nil {
			resultErr = ctx.Err()
		}
		resultErr = r.joinError(resultErr)
	}()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("start live comparison: %w", err)
	}
	sockPath, err := options.target()
	if err != nil {
		return err
	}
	refArgs, refPackets, err := parseStrace(ctx, refPath)
	if err != nil {
		return err
	}
	meta := recordingMetadata(refArgs, refPackets)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("load trace %s: %w", refPath, ctxErr)
	}

	if len(refArgs) > 0 {
		r.printInvocation("reference", refArgs)
	}
	if r.err != nil {
		return nil
	}

	refComparable := collectComparablePackets(meta, refPackets, filter, cmdFilter, waitForFirstWrite, filterText)
	if validationErr := validateReplayPairs(meta, refComparable, options.allowSensitive); validationErr != nil {
		return validationErr
	}
	dialCtx, cancel := context.WithTimeout(ctx, options.timeout)
	defer cancel()
	if ctxErr := dialCtx.Err(); ctxErr != nil {
		return fmt.Errorf("start replay connection: %w", ctxErr)
	}
	conn, err := dial(dialCtx, "unix", sockPath)
	cancel()
	if err != nil {
		return fmt.Errorf("failed to connect to %s: %w", sockPath, err)
	}
	defer func() {
		if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			resultErr = errors.Join(resultErr, fmt.Errorf("close replay connection: %w", closeErr))
		}
	}()

	r.printf("connected to winbind pipe\n")

	r.printf("reference packets to test: %d\n", len(refComparable))

	return r.replayPairs(ctx, conn, options, refComparable, ignoreCmdMismatch)
}

func validateReplayPairs(meta traceMetadata, packets []comparePacket, allowSensitive bool) error {
	if len(packets) == 0 {
		return errors.New("reference contains no replayable request/response pairs")
	}
	for i := 0; i < len(packets); i += 2 {
		request := packets[i]
		if request.op != dirWrite || i+1 >= len(packets) || packets[i+1].op != dirRead {
			return errors.New("reference requires complete alternating request/response pairs")
		}
		if _, _, err := splitReplayRequest(remapRequestForLiveCompat(meta, request.data)); err != nil {
			return err
		}
		if sensitiveCommand(meta, request.cmd, request.cmdName) && !allowSensitive {
			return fmt.Errorf("reference command %d may carry credentials; explicit --allow-sensitive-replay is required", request.cmd)
		}
		response := packets[i+1]
		if len(response.data) < replayHeaderBytes || len(response.data) > maxReplayResponse ||
			uint64(binary.LittleEndian.Uint32(response.data[:4])) != uint64(len(response.data)) {
			return fmt.Errorf("reference response %d has invalid or incomplete framing", response.packetNum)
		}
	}
	return nil
}

func (r *reportOutput) replayPairs(ctx context.Context, conn net.Conn, options replayOptions, refComparable []comparePacket, ignoreCmdMismatch rangeFilter[uint32]) error {
	matched := 0
	ignored := 0
	i := 0
	for ; i < len(refComparable) && r.err == nil; i += 2 {
		packetNum := i/2 + 1
		refPkt := refComparable[i]
		refResp := refComparable[i+1]
		meta := refPkt.meta

		// Send request to live winbind
		r.printf("\npacket %d: Sending %s request (cmd=%d)\n", packetNum, refPkt.op, refPkt.cmd)
		r.printReplayRequestAttribute(refPkt)

		if r.err != nil {
			break
		}
		requestToSend := remapRequestForLiveCompat(meta, refPkt.data)
		liveResponse, err := replayExchange(ctx, conn, requestToSend, options.timeout)
		if err != nil {
			return fmt.Errorf("replay request %d failed: %w", refPkt.packetNum, err)
		}

		if r.printReplayMatch(ctx, options.timeout, refPkt, refResp.data, liveResponse) {
			matched++
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("compare replay response: %w", err)
		}
		if !r.printReplayMismatch(refPkt, refResp, liveResponse, ignoreCmdMismatch) {
			return fmt.Errorf("response mismatch at packet %d", packetNum)
		}
		ignored++
	}

	if i < len(refComparable) {
		// The caller joins the report error after closing the connection.
		return nil
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish live comparison: %w", err)
	}
	r.printf("\n%d request/response pairs matched (including allowed compatibility variations); %d mismatches explicitly ignored\n", matched, ignored)
	return nil
}

func allowWinbindGarbageDiff(cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WinbindCmdListTrustedDomains && cmd != compatWinbinddXIDsToSIDs {
		return false, ""
	}
	if len(ref) != len(live) {
		return false, ""
	}
	if len(ref) < respHeaderSize+respDataSize {
		return false, ""
	}
	const (
		paddingGarbageStart = 3992
		paddingGarbageEnd   = 3997
	)
	allowedStart := respHeaderSize + paddingGarbageStart
	allowedEnd := respHeaderSize + paddingGarbageEnd
	foundDiff := false
	for i := range ref {
		if ref[i] == live[i] {
			continue
		}
		if i < allowedStart || i > allowedEnd {
			return false, ""
		}
		foundDiff = true
	}
	if !foundDiff {
		return false, ""
	}
	return true, "ignored winbindd padding garbage in Data[3992:3997]"
}

func (r *reportOutput) printReplayRequestAttribute(pkt comparePacket) {
	attrs := extractRequestAttributes(pkt.meta, pkt.data, false)
	if sensitiveCommand(pkt.meta, pkt.cmd, pkt.cmdName) || attrs == nil {
		return
	}
	for _, key := range []string{"target_name", "auth_username", "target_sid", "request_domain_sid", "agent_lookup"} {
		if value, ok := attrs[key]; ok {
			label := strings.TrimPrefix(key, "request_")
			r.printf("  request %s: %s\n", label, value)
			return
		}
	}
}

func (r *reportOutput) printReplayMatch(ctx context.Context, timeout time.Duration, pkt comparePacket, ref, live []byte) bool {
	if bytes.Equal(live, ref) {
		r.printf("  response matches reference ✓\n")
		return true
	}
	if ok, hint := allowWinbindGarbageDiff(pkt.cmd, ref, live); ok {
		r.printf("  response matches reference ✓ (%s)\n", replayComparisonNote(pkt, hint))
		return true
	}
	for _, check := range []func(traceMetadata, uint32, []byte, []byte) (bool, string){
		allowInfoVersionOnlyVariation,
		allowInterfaceVersionOnlyVariation,
		allowLookupNameNotFoundStructVersionVariation,
		allowCmd43ResponseMismatch,
		allowDomainInfoDNSCaseOnlyVariation,
	} {
		if ok, note := check(pkt.meta, pkt.cmd, ref, live); ok {
			r.printf("  note: %s\n", replayComparisonNote(pkt, note))
			return true
		}
	}
	if ok, note := allowGetDCNameVariation(ctx, timeout, pkt, live); ok {
		r.printf("  response VARIATION ~\n\n")
		r.printf("  %s\n", color.New(color.Bold, color.FgYellow).Sprint("RESPONSE VARIATION"))
		r.printf("  note: %s\n", replayComparisonNote(pkt, note))
		return true
	}
	return false
}

func (r *reportOutput) printReplayMismatch(pkt, response comparePacket, live []byte, ignore rangeFilter[uint32]) bool {
	r.printf("  response MISMATCH ✗\n\n")
	r.printf("  %s\n", color.New(color.Bold, color.FgRed).Sprint("RESPONSE MISMATCH"))
	r.printf("  reference length: %d bytes\n", len(response.data))
	r.printf("  live length: %d bytes\n", len(live))
	if pkt.redact || sensitiveCommand(pkt.meta, pkt.cmd, pkt.cmdName) {
		r.println("  credential-bearing or ambiguous payloads redacted")
		if !ignore.contains(pkt.cmd) {
			return false
		}
		r.printf("  MISMATCH IGNORED: cmd %d\n", pkt.cmd)
		return true
	}
	r.printReplayMismatchDetails(pkt, response, live)
	if !ignore.contains(pkt.cmd) {
		return false
	}
	r.printf("\n  %s\n", color.New(color.Bold, color.FgYellow).Sprint("MISMATCH IGNORED"))
	r.printf("  reason: cmd %d is configured by --ignore-cmd-mismatch\n", pkt.cmd)
	return true
}

func (r *reportOutput) printReplayMismatchDetails(pkt, response comparePacket, live []byte) {
	r.printf("\n  reference request:\n")
	if err := r.decodeRequest(pkt.meta, pkt.data, nil); err != nil {
		r.printf("    error decoding: %v\n", err)
	}
	// Both responses correspond to the same reference request.
	r.printf("\n  reference response:\n")
	if err := r.decodeResponse(pkt.meta, response.data, pkt.cmd, response.cmdName); err != nil {
		r.printf("    error decoding: %v\n", err)
	}
	r.printf("\n  live response:\n")
	if err := r.decodeResponse(pkt.meta, live, pkt.cmd, response.cmdName); err != nil {
		r.printf("    error decoding: %v\n", err)
	}
	if resolveEffectiveResponseCmd(pkt.meta, pkt.cmd, response.cmdName) == protocol.WinbindCmdPAMAuth {
		r.printPamAuthExtraEntryDiff(response.data, live)
	}
	r.printReplayFirstDifference(response.data, live)

	r.printf("\n")
	refData, refExtra := splitResponsePayload(response.data)
	liveData, liveExtra := splitResponsePayload(live)
	r.printByteDiffView("Data", refData, liveData)
	r.printByteDiffView("ExtraData", refExtra, liveExtra)
}

func (r *reportOutput) printReplayFirstDifference(ref, live []byte) {
	for i := 0; i < min(len(ref), len(live)); i++ {
		if ref[i] == live[i] {
			continue
		}
		if i >= 4 {
			r.printf("\n  first difference at byte %d:\n", i)
			r.printf("    reference: 0x%02x\n", ref[i])
			r.printf("    live: 0x%02x\n", live[i])
			return
		}
		refLength := int(binary.LittleEndian.Uint32(ref[:4]))
		liveLength := int(binary.LittleEndian.Uint32(live[:4]))
		byteDiff := liveLength - refLength
		suffix := "larger"
		if byteDiff < 0 {
			suffix = "smaller"
			byteDiff = -byteDiff
		}
		r.printf("\n  Length mismatch: Live test response (%d) is %d bytes %s than reference (%d)\n",
			liveLength, byteDiff, suffix, refLength)
		return
	}
}

func allowGetDCNameVariation(parent context.Context, timeout time.Duration, refPkt comparePacket, liveResponse []byte) (bool, string) {
	if !isGetDCNameCommand(refPkt.meta, refPkt.cmd) || refPkt.op != dirWrite || len(liveResponse) < 8 {
		return false, ""
	}

	req, err := protocol.ParseRequest(refPkt.data)
	if err != nil {
		return false, ""
	}
	domain := strings.TrimSuffix(strings.TrimSpace(extractGetDCNameTargetDomain(req)), ".")
	if domain == "" {
		return false, ""
	}

	payload, extra := splitResponsePayload(liveResponse)
	dcName, dcIP := parseGetDCNameResult(payload, extra)
	if dcName == "" {
		return false, ""
	}

	ctx, cancel := context.WithTimeout(parent, min(timeout, dcNameVariationLookupTimeout))
	defer cancel()

	service := "_ldap._tcp.dc._msdcs." + domain
	resolver := &net.Resolver{}
	_, addrs, err := resolver.LookupSRV(ctx, "", "", service)
	if err != nil || len(addrs) == 0 {
		return false, ""
	}

	if !srvHasTarget(addrs, dcName) {
		return false, ""
	}

	if dcIP == "" {
		return true, fmt.Sprintf("WINBINDD_GETDCNAME is inherently unpredictable; live DC %s matches DNS SRV for %s", dcName, domain)
	}

	addrsResp, err := resolver.LookupIPAddr(ctx, dcName)
	if err != nil || len(addrsResp) == 0 {
		return false, ""
	}

	for _, addr := range addrsResp {
		if addr.IP.String() == dcIP {
			return true, fmt.Sprintf("WINBINDD_GETDCNAME is inherently unpredictable; live DC %s (%s) matches DNS SRV for %s", dcName, dcIP, domain)
		}
	}

	return false, ""
}

func srvHasTarget(addrs []*net.SRV, name string) bool {
	for _, srv := range addrs {
		target := strings.TrimSuffix(strings.TrimSpace(srv.Target), ".")
		if strings.EqualFold(target, name) {
			return true
		}
	}
	return false
}

func allowInterfaceVersionOnlyVariation(meta traceMetadata, cmd uint32, ref []byte, live []byte) (bool, string) {
	if !isInterfaceVersionResponseCommand(cmd) {
		return false, ""
	}

	refAttrs := extractResponseAttributesForCmd(meta, ref, cmd, "")
	liveAttrs := extractResponseAttributesForCmd(meta, live, cmd, "")
	refVersion, refOK := refAttrs["interface_version"]
	liveVersion, liveOK := liveAttrs["interface_version"]
	if !refOK || !liveOK || refVersion == "" || liveVersion == "" || refVersion == liveVersion {
		return false, ""
	}

	keys := collectAttributeKeys(refAttrs, liveAttrs)
	for _, key := range keys {
		switch key {
		case "interface_version", "data_preview", "extra_preview":
			continue
		}
		refVal, refExists := refAttrs[key]
		liveVal, liveExists := liveAttrs[key]
		if refExists != liveExists || refVal != liveVal {
			return false, ""
		}
	}

	return true, fmt.Sprintf("interface_version differs (ref=%s live=%s), continuing", refVersion, liveVersion)
}

func allowInfoVersionOnlyVariation(meta traceMetadata, cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WinbindCmdInfo {
		return false, ""
	}

	refAttrs := extractResponseAttributesForCmd(meta, ref, cmd, "")
	liveAttrs := extractResponseAttributesForCmd(meta, live, cmd, "")
	refVersion, refOK := refAttrs["version"]
	liveVersion, liveOK := liveAttrs["version"]
	if !refOK || !liveOK || refVersion == "" || liveVersion == "" || refVersion == liveVersion {
		return false, ""
	}

	keys := collectAttributeKeys(refAttrs, liveAttrs)
	for _, key := range keys {
		switch key {
		case "version", "data_preview", "extra_preview":
			continue
		}
		refVal, refExists := refAttrs[key]
		liveVal, liveExists := liveAttrs[key]
		if refExists != liveExists || refVal != liveVal {
			return false, ""
		}
	}

	return true, fmt.Sprintf("cmd33 version differs (ref=%s live=%s), continuing", refVersion, liveVersion)
}

func allowLookupNameNotFoundStructVersionVariation(meta traceMetadata, cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WinbindCmdLookupName && cmd != compatWinbinddLookupName {
		return false, ""
	}
	if len(ref) != len(live) || len(ref) < 8 {
		return false, ""
	}

	refAttrs := extractResponseAttributesForCmd(meta, ref, cmd, "")
	liveAttrs := extractResponseAttributesForCmd(meta, live, cmd, "")
	if refAttrs["account_type"] != "0" || liveAttrs["account_type"] != "0" {
		return false, ""
	}
	if refAttrs["sid"] != "" || liveAttrs["sid"] != "" {
		return false, ""
	}

	refStruct := binary.LittleEndian.Uint32(ref[4:8])
	liveStruct := binary.LittleEndian.Uint32(live[4:8])
	if refStruct == liveStruct {
		return false, ""
	}

	refNormalized := make([]byte, len(ref))
	liveNormalized := make([]byte, len(live))
	copy(refNormalized, ref)
	copy(liveNormalized, live)
	copy(liveNormalized[4:8], refNormalized[4:8])
	if !bytes.Equal(refNormalized, liveNormalized) {
		return false, ""
	}

	return true, fmt.Sprintf("cmd22 not-found struct_version differs (ref=%d live=%d), continuing", refStruct, liveStruct)
}

func allowCmd43ResponseMismatch(meta traceMetadata, cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WinbindCmdAllocateUID {
		return false, ""
	}

	if bytes.Equal(ref, live) {
		return false, ""
	}

	refName := "<missing>"
	liveName := "<missing>"
	if attrs := extractResponseAttributesForCmd(meta, ref, protocol.WinbindCmdNetBIOSName, winbindCmdNameNetBIOSName); attrs != nil {
		if name, ok := attrs["name"]; ok {
			refName = name
		}
	}
	if attrs := extractResponseAttributesForCmd(meta, live, protocol.WinbindCmdNetBIOSName, winbindCmdNameNetBIOSName); attrs != nil {
		if name, ok := attrs["name"]; ok {
			liveName = name
		}
	}

	return true, fmt.Sprintf("cmd43 response differs (ref_netbios=%s live_netbios=%s), continuing", refName, liveName)
}

func allowDomainInfoDNSCaseOnlyVariation(meta traceMetadata, cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WinbindCmdDomainInfo {
		return false, ""
	}

	if bytes.Equal(ref, live) {
		return false, ""
	}

	refAttrs := extractResponseAttributesForCmd(meta, ref, cmd, "")
	liveAttrs := extractResponseAttributesForCmd(meta, live, cmd, "")
	refDNS, refOK := refAttrs["dns_domain"]
	liveDNS, liveOK := liveAttrs["dns_domain"]
	if !refOK || !liveOK || refDNS == "" || liveDNS == "" || !strings.EqualFold(refDNS, liveDNS) {
		return false, ""
	}

	keys := collectAttributeKeys(refAttrs, liveAttrs)
	for _, key := range keys {
		switch key {
		case "dns_domain", "data_preview", "extra_preview":
			continue
		}
		refVal, refExists := refAttrs[key]
		liveVal, liveExists := liveAttrs[key]
		if refExists != liveExists || refVal != liveVal {
			return false, ""
		}
	}

	return true, fmt.Sprintf("cmd35 dns_domain differs only in case (ref_dns_domain=%s live_dns_domain=%s), continuing", refDNS, liveDNS)
}

func isInterfaceVersionResponseCommand(cmd uint32) bool {
	return cmd == protocol.WinbindCmdNull ||
		cmd == protocol.WinbindCmdInterfaceVersion ||
		cmd == protocol.WinbindCmdInterfaceVersionQuery ||
		cmd == protocol.WinbindCmdPing
}

func parseGetDCNameResult(payload []byte, extra []byte) (string, string) {
	var dcName string
	var dcIP string

	if len(payload) > 0 {
		dcName = strings.TrimSpace(protocol.ExtractString(payload[:min(len(payload), protocol.WinbindFixedStringLen)]))
	}

	if len(payload) >= 2*protocol.WinbindFixedStringLen {
		dcIP = strings.TrimSpace(protocol.ExtractString(payload[protocol.WinbindFixedStringLen : 2*protocol.WinbindFixedStringLen]))
	}

	extraName, extraIP := parseGetDCNameExtra(extra)
	if dcName == "" {
		dcName = extraName
	}
	if dcIP == "" {
		dcIP = extraIP
	}

	return dcName, dcIP
}

func parseGetDCNameExtra(extra []byte) (string, string) {
	if len(extra) == 0 {
		return "", ""
	}
	lines := bytes.Split(extra, []byte{'\n'})
	if len(lines) < 2 {
		return "", ""
	}

	name := strings.TrimSpace(strings.TrimRight(string(lines[0]), "\x00"))
	ip := strings.TrimSpace(strings.TrimRight(string(lines[1]), "\x00"))
	return name, ip
}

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
