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

	compareCount := len(refComparable)
	if len(targetComparable) < compareCount {
		compareCount = len(targetComparable)
	}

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
	if len(refComparable) == 0 {
		return fmt.Errorf("reference contains no replayable request/response pairs")
	}
	for i := 0; i < len(refComparable); i += 2 {
		if refComparable[i].op != "write" || i+1 >= len(refComparable) || refComparable[i+1].op != "read" {
			return fmt.Errorf("reference requires complete alternating request/response pairs")
		}
		if _, _, validationErr := splitReplayRequest(remapRequestForLiveCompat(meta, refComparable[i].data)); validationErr != nil {
			return validationErr
		}
		if sensitiveCommand(meta, refComparable[i].cmd, refComparable[i].cmdName) && !options.allowSensitive {
			return fmt.Errorf("reference command %d may carry credentials; explicit --allow-sensitive-replay is required", refComparable[i].cmd)
		}
		response := refComparable[i+1].data
		if len(response) < replayHeaderBytes || len(response) > maxReplayResponse ||
			uint64(binary.LittleEndian.Uint32(response[:4])) != uint64(len(response)) {
			return fmt.Errorf("reference response %d has invalid or incomplete framing", refComparable[i+1].packetNum)
		}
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

	matched := 0
	ignored := 0
	for i := 0; i < len(refComparable); i += 2 {
		if r.err != nil {
			return nil
		}
		packetNum := i/2 + 1
		refPkt := refComparable[i]
		refResp := refComparable[i+1]

		// Send request to live winbind
		r.printf("\npacket %d: Sending %s request (cmd=%d)\n", packetNum, refPkt.op, refPkt.cmd)
		if reqAttrs := extractRequestAttributes(meta, refPkt.data, false); !sensitiveCommand(meta, refPkt.cmd, refPkt.cmdName) && reqAttrs != nil {
			if targetName, ok := reqAttrs["target_name"]; ok {
				r.printf("  request target_name: %s\n", targetName)
			} else if authUser, ok := reqAttrs["auth_username"]; ok {
				r.printf("  request auth_username: %s\n", authUser)
			} else if targetSID, ok := reqAttrs["target_sid"]; ok {
				r.printf("  request target_sid: %s\n", targetSID)
			} else if domainSID, ok := reqAttrs["request_domain_sid"]; ok {
				r.printf("  request domain_sid: %s\n", domainSID)
			} else if agentLookup, ok := reqAttrs["agent_lookup"]; ok {
				r.printf("  request agent_lookup: %s\n", agentLookup)
			}
		}

		if r.err != nil {
			return nil
		}
		requestToSend := remapRequestForLiveCompat(meta, refPkt.data)
		liveResponse, err := replayExchange(ctx, conn, requestToSend, options.timeout)
		if err != nil {
			return fmt.Errorf("replay request %d failed: %w", refPkt.packetNum, err)
		}

		// Compare responses
		if bytes.Equal(liveResponse, refResp.data) {
			r.printf("  response matches reference ✓\n")
		} else if ok, hint := allowWinbindGarbageDiff(refPkt.cmd, refResp.data, liveResponse); ok {
			r.printf("  response matches reference ✓ (%s)\n", replayComparisonNote(refPkt, hint))
		} else if ok, note := allowInfoVersionOnlyVariation(meta, refPkt.cmd, refResp.data, liveResponse); ok {
			r.printf("  note: %s\n", replayComparisonNote(refPkt, note))
		} else if ok, note := allowInterfaceVersionOnlyVariation(meta, refPkt.cmd, refResp.data, liveResponse); ok {
			r.printf("  note: %s\n", replayComparisonNote(refPkt, note))
		} else if ok, note := allowLookupNameNotFoundStructVersionVariation(meta, refPkt.cmd, refResp.data, liveResponse); ok {
			r.printf("  note: %s\n", replayComparisonNote(refPkt, note))
		} else if ok, note := allowCmd43ResponseMismatch(meta, refPkt.cmd, refResp.data, liveResponse); ok {
			r.printf("  note: %s\n", replayComparisonNote(refPkt, note))
		} else if ok, note := allowDomainInfoDNSCaseOnlyVariation(meta, refPkt.cmd, refResp.data, liveResponse); ok {
			r.printf("  note: %s\n", replayComparisonNote(refPkt, note))
		} else if ok, note := allowGetDCNameVariation(ctx, options.timeout, refPkt, liveResponse); ok {
			r.printf("  response VARIATION ~\n\n")
			r.printf("  %s\n", color.New(color.Bold, color.FgYellow).Sprint("RESPONSE VARIATION"))
			r.printf("  note: %s\n", replayComparisonNote(refPkt, note))
		} else {
			if err := ctx.Err(); err != nil {
				return fmt.Errorf("compare replay response: %w", err)
			}
			// Mismatch detected - show detailed comparison
			r.printf("  response MISMATCH ✗\n\n")
			r.printf("  %s\n", color.New(color.Bold, color.FgRed).Sprint("RESPONSE MISMATCH"))
			r.printf("  reference length: %d bytes\n", len(refResp.data))
			r.printf("  live length: %d bytes\n", len(liveResponse))
			if refPkt.redact || sensitiveCommand(meta, refPkt.cmd, refPkt.cmdName) {
				r.println("  credential-bearing or ambiguous payloads redacted")
				if ignoreCmdMismatch.contains(refPkt.cmd) {
					r.printf("  MISMATCH IGNORED: cmd %d\n", refPkt.cmd)
					ignored++
					continue
				}
				return fmt.Errorf("response mismatch at packet %d", packetNum)
			}

			r.printf("\n  reference request:\n")
			if _, err := r.decodeRequest(meta, refPkt.data, refPkt.cmd, nil); err != nil {
				r.printf("    error decoding: %v\n", err)
			}

			// Decode both responses
			// The live response is to the reference request, not a second recording.
			r.printf("\n  reference response:\n")
			if err := r.decodeResponse(meta, refResp.data, refPkt.cmd, refResp.cmdName); err != nil {
				r.printf("    error decoding: %v\n", err)
			}

			r.printf("\n  live response:\n")
			if err := r.decodeResponse(meta, liveResponse, refPkt.cmd, refResp.cmdName); err != nil {
				r.printf("    error decoding: %v\n", err)
			}
			if resolveEffectiveResponseCmd(meta, refPkt.cmd, refResp.cmdName) == protocol.WINBINDD_PAM_AUTH {
				r.printPamAuthExtraEntryDiff(refResp.data, liveResponse)
			}

			// Show byte-by-byte comparison for first difference
			// First check if the difference is only in the Length field (first 4 bytes)
			firstDiffByte := -1
			for j := 0; j < len(refResp.data) && j < len(liveResponse); j++ {
				if refResp.data[j] != liveResponse[j] {
					firstDiffByte = j
					break
				}
			}

			// If first difference is in Length field (bytes 0-3), show special message
			if firstDiffByte >= 0 && firstDiffByte < 4 {
				refLength := int(binary.LittleEndian.Uint32(refResp.data[0:4]))
				liveLength := int(binary.LittleEndian.Uint32(liveResponse[0:4]))
				byteDiff := liveLength - refLength
				suffix := "larger"
				if byteDiff < 0 {
					suffix = "smaller"
					byteDiff = -byteDiff
				}
				r.printf("\n  Length mismatch: Live test response (%d) is %d bytes %s than reference (%d)\n",
					liveLength, byteDiff, suffix, refLength)
			} else if firstDiffByte >= 0 {
				r.printf("\n  first difference at byte %d:\n", firstDiffByte)
				r.printf("    reference: 0x%02x\n", refResp.data[firstDiffByte])
				r.printf("    live: 0x%02x\n", liveResponse[firstDiffByte])
			}

			// Show byte-diff view for Data and ExtraData only
			r.printf("\n")
			refData, refExtra := splitResponsePayload(refResp.data)
			liveData, liveExtra := splitResponsePayload(liveResponse)
			r.printByteDiffView("Data", refData, liveData)
			r.printByteDiffView("ExtraData", refExtra, liveExtra)

			if ignoreCmdMismatch.contains(refPkt.cmd) {
				r.printf("\n  %s\n", color.New(color.Bold, color.FgYellow).Sprint("MISMATCH IGNORED"))
				r.printf("  reason: cmd %d is configured by --ignore-cmd-mismatch\n", refPkt.cmd)
				ignored++
				continue
			}
			return fmt.Errorf("response mismatch at packet %d", packetNum)
		}
		matched++
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("finish live comparison: %w", err)
	}
	r.printf("\n%d request/response pairs matched (including allowed compatibility variations); %d mismatches explicitly ignored\n", matched, ignored)
	return nil
}

func allowWinbindGarbageDiff(cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WINBINDD_LIST_TRUSTDOM && cmd != compatWinbinddXIDsToSIDs {
		return false, ""
	}
	if len(ref) != len(live) {
		return false, ""
	}
	if len(ref) < 8+4000 {
		return false, ""
	}
	allowedStart := 8 + 3992
	allowedEnd := 8 + 3997
	foundDiff := false
	for i := 0; i < len(ref); i++ {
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

func allowGetDCNameVariation(parent context.Context, timeout time.Duration, refPkt comparePacket, liveResponse []byte) (bool, string) {
	if !isGetDCNameCommand(refPkt.meta, refPkt.cmd) {
		return false, ""
	}
	if refPkt.op != "write" {
		return false, ""
	}
	if len(liveResponse) < 8 {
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

	matched := false
	for _, srv := range addrs {
		target := strings.TrimSuffix(strings.TrimSpace(srv.Target), ".")
		if strings.EqualFold(target, dcName) {
			matched = true
			break
		}
	}
	if !matched {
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
	if cmd != protocol.WINBINDD_INFO {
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
	if cmd != protocol.WINBINDD_LOOKUPNAME && cmd != compatWinbinddLookupName {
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
	if cmd != protocol.WINBINDD_ALLOCATE_UID {
		return false, ""
	}

	if bytes.Equal(ref, live) {
		return false, ""
	}

	refName := "<missing>"
	liveName := "<missing>"
	if attrs := extractResponseAttributesForCmd(meta, ref, protocol.WINBINDD_NETBIOS_NAME, "WINBINDD_NETBIOS_NAME"); attrs != nil {
		if name, ok := attrs["name"]; ok {
			refName = name
		}
	}
	if attrs := extractResponseAttributesForCmd(meta, live, protocol.WINBINDD_NETBIOS_NAME, "WINBINDD_NETBIOS_NAME"); attrs != nil {
		if name, ok := attrs["name"]; ok {
			liveName = name
		}
	}

	return true, fmt.Sprintf("cmd43 response differs (ref_netbios=%s live_netbios=%s), continuing", refName, liveName)
}

func allowDomainInfoDNSCaseOnlyVariation(meta traceMetadata, cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WINBINDD_DOMAIN_INFO {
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
	return cmd == protocol.WINBINDD_NULL ||
		cmd == protocol.WINBINDD_INTERFACE_VERSION_OP ||
		cmd == protocol.WINBINDD_INTERFACE_VERSION_QUERY ||
		cmd == protocol.WINBINDD_PING
}

func parseGetDCNameResult(payload []byte, extra []byte) (string, string) {
	var dcName string
	var dcIP string

	if len(payload) >= protocol.FSTRING_LEN {
		dcName = strings.TrimSpace(protocol.ExtractString(payload[:protocol.FSTRING_LEN]))
	} else {
		dcName = strings.TrimSpace(protocol.ExtractString(payload))
	}

	if len(payload) >= 2*protocol.FSTRING_LEN {
		dcIP = strings.TrimSpace(protocol.ExtractString(payload[protocol.FSTRING_LEN : 2*protocol.FSTRING_LEN]))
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
	var lastWriteWasELF bool
	var foundFirstWrite bool
	var lastCmd uint32
	var lastCmdName string
	var validPacketNum int

	for i := 0; i < len(packets); i++ {
		pkt := packets[i]

		data := pkt.data
		if pkt.op == "read" {
			if isELFMagic(data) {
				continue
			}
			if filterText && isTextLikeData(data) && !isValidWinbindResponse(data) {
				continue
			}
		}

		declaredLen, ok := packetDeclaredLength(data)
		consumedUntil := i
		if ok && int(declaredLen) > len(data) {
			data, consumedUntil = appendFollowingPackets(packets, i, int(declaredLen))
			if len(data) != int(declaredLen) {
				if pkt.op == "write" {
					continue
				}
			}
		}

		if consumedUntil > i {
			i = consumedUntil
		}

		var currentCmd uint32
		var shouldShow bool
		if pkt.op == "write" {
			foundFirstWrite = true
			lastWriteWasELF = isELFMagic(data)
			if lastWriteWasELF {
				continue
			}
			if req, err := protocol.ParseRequest(data); err == nil {
				if merged, sidebandUntil := appendRequestSideband(meta, packets, i, data, req); sidebandUntil > consumedUntil {
					data = merged
					consumedUntil = sidebandUntil
				}
				currentCmd = req.Cmd
				lastCmd = currentCmd
				lastCmdName = commandNameForRequest(meta, req, data)
				shouldShow = len(cmdFilter) == 0 || cmdFilter[currentCmd]
			} else {
				shouldShow = false
			}
		} else {
			if lastWriteWasELF {
				lastWriteWasELF = false
				continue
			}
			if waitForFirstWrite && !foundFirstWrite {
				continue
			}
			if isEmptyRead(data) {
				continue
			}
			currentCmd = lastCmd
			shouldShow = len(cmdFilter) == 0 || cmdFilter[lastCmd]
		}

		if consumedUntil > i {
			i = consumedUntil
		}

		if !shouldShow {
			continue
		}

		// Increment valid packet counter BEFORE filter check
		validPacketNum++

		// Apply packet filter as the final gate
		if !filter.allows(validPacketNum) {
			continue
		}

		cmdName := lastCmdName
		if pkt.op == "write" {
			cmdName = commandName(currentCmd)
			if req, err := protocol.ParseRequest(data); err == nil {
				cmdName = commandNameForRequest(meta, req, data)
			}
		} else if cmdName == "" {
			cmdName = commandNameForResponse(meta, currentCmd, nil)
		}
		out = append(out, comparePacket{
			meta:      meta,
			op:        pkt.op,
			data:      data,
			line:      pkt.line,
			cmd:       currentCmd,
			cmdName:   cmdName,
			length:    len(data),
			packetNum: validPacketNum,
			redact:    sensitiveCommand(meta, currentCmd, cmdName),
		})
	}

	return out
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
	maxLen := len(refVal)
	if len(targetVal) > maxLen {
		maxLen = len(targetVal)
	}

	var refBuf strings.Builder
	var targetBuf strings.Builder
	for i := 0; i < maxLen; i++ {
		var refCh byte
		var targetCh byte
		haveRef := i < len(refVal)
		haveTarget := i < len(targetVal)
		if haveRef {
			refCh = refVal[i]
		}
		if haveTarget {
			targetCh = targetVal[i]
		}
		same := haveRef && haveTarget && refCh == targetCh
		if haveRef {
			if same {
				refBuf.WriteString(base.Sprintf("%c", refCh))
			} else {
				refBuf.WriteString(diff.Sprintf("%c", refCh))
			}
		}
		if haveTarget {
			if same {
				targetBuf.WriteString(base.Sprintf("%c", targetCh))
			} else {
				targetBuf.WriteString(diff.Sprintf("%c", targetCh))
			}
		}
	}

	return refBuf.String(), targetBuf.String()
}

func (r *reportOutput) printCompareDataField(refData []byte, targetData []byte, pidOnly bool) {
	label := fmt.Sprintf("  %-6s ", "data")
	refPreview := formatBytesPreview(refData, 64)
	targetPreview := formatBytesPreview(targetData, 64)
	if refPreview == targetPreview {
		grey := color.New(color.FgHiBlack)
		r.printf("%sval=%s\n", label, grey.Sprint(refPreview))
		return
	}
	if pidOnly {
		refStyled, targetStyled := highlightPIDHexBytes(refData, targetData, 64)
		r.printf("%sref=%s\n", label, refStyled)
		r.printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetStyled)
		return
	}
	refStyled, targetStyled := highlightHexByteDiff(refData, targetData, 64)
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
	maxLen := len(ref)
	if len(target) > maxLen {
		maxLen = len(target)
	}
	for i := 0; i < maxLen; i++ {
		if i < len(ref) {
			chunk := fmt.Sprintf("%02x", ref[i])
			if i >= 12 && i < 16 {
				refBuf.WriteString(pidStyle.Sprint(chunk))
			} else {
				refBuf.WriteString(base.Sprint(chunk))
			}
		}
		if i < len(target) {
			chunk := fmt.Sprintf("%02x", target[i])
			if i >= 12 && i < 16 {
				targetBuf.WriteString(pidStyle.Sprint(chunk))
			} else {
				targetBuf.WriteString(base.Sprint(chunk))
			}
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
	maxLen := len(ref)
	if len(target) > maxLen {
		maxLen = len(target)
	}
	for i := 0; i < maxLen; i++ {
		var refByte byte
		var targetByte byte
		haveRef := i < len(ref)
		haveTarget := i < len(target)
		if haveRef {
			refByte = ref[i]
		}
		if haveTarget {
			targetByte = target[i]
		}
		same := haveRef && haveTarget && refByte == targetByte
		if haveRef {
			chunk := fmt.Sprintf("%02x", refByte)
			if same {
				refBuf.WriteString(base.Sprint(chunk))
			} else {
				refBuf.WriteString(diff.Sprint(chunk))
			}
		}
		if haveTarget {
			chunk := fmt.Sprintf("%02x", targetByte)
			if same {
				targetBuf.WriteString(base.Sprint(chunk))
			} else {
				targetBuf.WriteString(diff.Sprint(chunk))
			}
		}
	}
	return refBuf.String(), targetBuf.String()
}

func isPIDOnlyDataDiff(ref comparePacket, target comparePacket) bool {
	if ref.op != "write" || target.op != "write" {
		return false
	}
	if len(ref.data) != len(target.data) {
		return false
	}
	if len(ref.data) < 16 {
		return false
	}
	pidDiff := false
	for i := 0; i < len(ref.data); i++ {
		if ref.data[i] == target.data[i] {
			continue
		}
		if i >= 12 && i < 16 {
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
	if ref.op == "write" {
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
	if len(data) < 8 {
		return nil, nil
	}
	dataStart := 8
	dataEnd := dataStart + 4000
	if dataEnd > len(data) {
		dataEnd = len(data)
	}
	payload := data[dataStart:dataEnd]
	var extra []byte
	if len(data) > dataStart+4000 {
		extra = data[dataStart+4000:]
	}
	return payload, extra
}

func (r *reportOutput) printByteDiffView(label string, ref []byte, live []byte) {
	maxLen := len(ref)
	if len(live) > maxLen {
		maxLen = len(live)
	}
	if maxLen == 0 {
		r.printf("  %s differences: none\n", label)
		return
	}
	found := false
	for i := 0; i < maxLen; i++ {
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
