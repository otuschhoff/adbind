// Command strace-decode parses wbinfo strace logs and prints decoded packets.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/fatih/color"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/spf13/cobra"
)

// stracePacket is a decoded read/write payload from fd=3.
// Trace classification tolerates fragmented records; these are heuristics, not wire layouts.
const (
	textLikePercentThreshold = 95
	responseLengthSlackBytes = 1000
	traceFrameAllowanceBytes = 4096
)

type stracePacket struct {
	op   string
	data []byte
	line int
}

// main wires the Cobra CLI and dispatches parsing/decoding.
func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := newCommand().ExecuteContext(ctx); err != nil {
		os.Exit(1)
	}
}

func newCommand() *decoderCommand {
	var filePath string
	var refFilePath string
	var packetFilter string
	var cmdFilter string
	var ignoreCmdMismatchFilter string
	var noWaitForWrite bool
	var enableTextFilter bool
	var dumpPacketHex bool
	replay := replayOptions{timeout: defaultReplayTimeout}

	rootCmd := &cobra.Command{
		Use:   "strace-decode",
		Short: "Decode wbinfo strace recordings",
	}
	command := &decoderCommand{Command: rootCmd}

	showCmd := &cobra.Command{
		Use:   "show",
		Short: "Show decoded strace recording",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(filePath) == "" {
				return errors.New("--file is required")
			}
			filter, err := parsePacketFilter(packetFilter)
			if err != nil {
				return fmt.Errorf("invalid --packet filter: %w", err)
			}
			cmdNums, err := parseCommandFilter(cmdFilter)
			if err != nil {
				return fmt.Errorf("invalid --cmd filter: %w", err)
			}
			if _, err := parseIgnoreCmdMismatchFilter(ignoreCmdMismatchFilter); err != nil {
				return fmt.Errorf("invalid --ignore-cmd-mismatch: %w", err)
			}
			report := &reportOutput{out: command.reportWriter(), dumpPacketHex: dumpPacketHex}
			reportErr := report.run(filePath, filter, cmdNums, !noWaitForWrite, enableTextFilter)
			if report.err != nil {
				cmd.SilenceUsage = true
			}
			return reportErr
		},
	}

	compareCmd := &cobra.Command{
		Use:   "compare",
		Short: "Compare two strace recordings",
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(filePath) == "" {
				return errors.New("--file is required")
			}
			if strings.TrimSpace(refFilePath) == "" {
				return errors.New("--ref-file is required")
			}
			filter, err := parsePacketFilter(packetFilter)
			if err != nil {
				return fmt.Errorf("invalid --packet filter: %w", err)
			}
			cmdNums, err := parseCommandFilter(cmdFilter)
			if err != nil {
				return fmt.Errorf("invalid --cmd filter: %w", err)
			}
			if _, err := parseIgnoreCmdMismatchFilter(ignoreCmdMismatchFilter); err != nil {
				return fmt.Errorf("invalid --ignore-cmd-mismatch: %w", err)
			}
			report := &reportOutput{out: command.reportWriter(), dumpPacketHex: dumpPacketHex}
			reportErr := report.compareStrace(refFilePath, filePath, filter, cmdNums, !noWaitForWrite, enableTextFilter)
			if report.err != nil {
				cmd.SilenceUsage = true
			}
			return reportErr
		},
	}

	liveTestCmd := &cobra.Command{
		Use:          "live-test",
		Short:        "Test live winbind against reference strace",
		Long:         "Send requests from strace to the live winbind pipe and compare responses against the reference strace",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(filePath) == "" {
				return errors.New("--file is required")
			}
			filter, err := parsePacketFilter(packetFilter)
			if err != nil {
				return fmt.Errorf("invalid --packet filter: %w", err)
			}
			cmdNums, err := parseCommandFilter(cmdFilter)
			if err != nil {
				return fmt.Errorf("invalid --cmd filter: %w", err)
			}
			ignoreCmdMismatches, err := parseIgnoreCmdMismatchFilter(ignoreCmdMismatchFilter)
			if err != nil {
				return fmt.Errorf("invalid --ignore-cmd-mismatch: %w", err)
			}
			report := &reportOutput{out: command.reportWriter(), dumpPacketHex: dumpPacketHex}
			return report.liveTest(
				cmd.Context(), replay, filePath, filter, cmdNums, !noWaitForWrite, enableTextFilter, ignoreCmdMismatches,
			)
		},
	}

	rootCmd.PersistentFlags().StringVar(&filePath, "file", "", "Path to the strace recording file")
	rootCmd.PersistentFlags().StringVar(&packetFilter, "packet", "", "Filter packets by number (e.g., '1,3,6-9')")
	rootCmd.PersistentFlags().StringVar(&cmdFilter, "cmd", "", "Filter by command number (e.g., '0,18')")
	rootCmd.PersistentFlags().StringVar(&ignoreCmdMismatchFilter, "ignore-cmd-mismatch", "", "Do not halt on response mismatches for these cmd IDs (e.g., '46,100-105'); mismatches are logged and execution continues")
	rootCmd.PersistentFlags().BoolVar(&noWaitForWrite, "no-wait-for-write", false, "Show reads before the first write syscall")
	rootCmd.PersistentFlags().BoolVar(&enableTextFilter, "text-filter", false, "Filter out text-like read data")
	rootCmd.PersistentFlags().BoolVar(&dumpPacketHex, "dump-packet", false, "Print full packet hexdumps in decode output")
	compareCmd.Flags().StringVar(&refFilePath, "ref-file", "", "Path to the reference strace recording file")
	liveTestCmd.Flags().StringVar(&replay.socket, "socket", "", "Explicit absolute Unix socket to replay against (mutually exclusive with --config)")
	liveTestCmd.Flags().StringVar(&replay.config, "config", "", "Explicit configuration supplying the replay socket; invalid files fail without fallback")
	liveTestCmd.Flags().DurationVar(&replay.timeout, "timeout", defaultReplayTimeout, "Dial and per-request I/O budget (positive, at most 1m)")
	liveTestCmd.Flags().BoolVar(&replay.allowSensitive, "allow-sensitive-replay", false, "Explicitly permit credential-bearing or ambiguous commands; output stays redacted and requests are never retried")

	rootCmd.AddCommand(showCmd, compareCmd, liveTestCmd)

	return command
}

// run loads the strace file and prints decoded packet details, optionally filtered.
func (r *reportOutput) run(path string, filter map[int]bool, cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool) error {
	args, packets, err := parseStrace(path)
	if err != nil {
		return err
	}
	meta := recordingMetadata(args, packets)

	if len(args) > 0 {
		r.printInvocation("wbinfo", args)
	}
	if r.err != nil {
		return r.err
	}

	// First pass: count valid packets (those that won't be filtered)
	validPacketCount := countValidPackets(meta, packets, filter, waitForFirstWrite, filterText)
	r.printf("packets: %d\n", validPacketCount)

	commonIDs := collectCommonUIDGID(meta, packets)
	if commonIDs != nil {
		r.printf("common uid/gid: uid=%d gid=%d\n", commonIDs.uid, commonIDs.gid)
	}

	// Track if previous write contained ELF magic bytes
	var lastWriteWasELF bool

	// Track if we've seen the first write syscall
	var foundFirstWrite bool

	var lastCmd uint32
	var lastCmdName string
	var validPacketNum int // Counter for valid packets only
	for i := 0; i < len(packets) && r.err == nil; i++ {
		pkt := packets[i]

		data := pkt.data

		// Quick checks for read packets before attempting coalescing
		if pkt.op == "read" {
			// Skip read packets that contain ELF magic bytes (do this early to avoid unnecessary coalescing)
			if isELFMagic(data) {
				continue
			}
			// Skip read packets that are clearly text data, but NOT if they look like valid winbind responses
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
					// Only warn if this is not obviously non-protocol data (e.g., text files)
					if !isTextLikeData(packets[i].data) {
						r.warnPacketAppendFailure(i+1, pkt.op, int(declaredLen), len(data))
					}
					continue
				}
			}
		}

		if consumedUntil > i {
			i = consumedUntil
		}

		// Decode request to get cmd if this is a write packet
		var currentCmd uint32
		var shouldShow bool
		if pkt.op == "write" {
			// Mark that we've found the first write
			foundFirstWrite = true

			// Check if this write contains ELF magic bytes
			lastWriteWasELF = isELFMagic(data)
			if lastWriteWasELF {
				// Skip displaying this write and the following read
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
			// For read packets, skip if previous write was ELF
			if lastWriteWasELF {
				lastWriteWasELF = false
				continue
			}
			// Skip read packets before the first write (unless disabled)
			if waitForFirstWrite && !foundFirstWrite {
				continue
			}
			// Skip empty reads
			if isEmptyRead(data) {
				continue
			}
			// For read packets, use lastCmd
			shouldShow = len(cmdFilter) == 0 || cmdFilter[lastCmd]
		}

		if consumedUntil > i {
			i = consumedUntil
		}

		if !shouldShow {
			continue
		}

		// Increment valid packet counter BEFORE packet filter check
		validPacketNum++

		// NOW apply packet filter after all other filtering
		if len(filter) > 0 && !filter[validPacketNum] {
			continue
		}

		// Format header with colors
		var opText string
		if pkt.op == "write" {
			opText = color.New(color.Bold, color.Underline).Sprint("TX") + " " + color.New(color.FgGreen).Sprint("(write)")
		} else {
			opText = color.New(color.Bold, color.Underline).Sprint("RX") + " " + color.New(color.FgBlue).Sprint("(read)")
		}

		lenStr := strconv.Itoa(len(data))
		headerStr := fmt.Sprintf("\npacket %d: %s fd=3 len=%s line=%d", validPacketNum, opText, lenStr, pkt.line)
		r.println(headerStr)

		switch pkt.op {
		case "write":
			_, err := r.decodeRequest(meta, data, currentCmd, commonIDs)
			if err != nil {
				r.printf("  decode error: %v\n", err)
			}
		case "read":
			if err := r.decodeResponse(meta, data, lastCmd, lastCmdName); err != nil {
				r.printf("  decode error: %v\n", err)
			}
		}
	}

	return r.err
}

type comparePacket struct {
	meta      traceMetadata
	op        string
	data      []byte
	line      int
	cmd       uint32
	cmdName   string
	length    int
	packetNum int
	redact    bool
}

const (
	// In some Samba traces, raw cmd 3 is WINBINDD_GETPWSID.
	compatWinbinddGetPwSid uint32 = 3
	// Some Samba builds emit LOOKUP commands with raw IDs 21/22.
	compatWinbinddLookupSid  uint32 = 21
	compatWinbinddLookupName uint32 = 22
	// In Samba's enum winbindd_cmd, raw cmd 26 is WINBINDD_XIDS_TO_SIDS.
	compatWinbinddXIDsToSIDs uint32 = 26
	// In Samba's enum winbindd_cmd, raw cmd 31 is WINBINDD_PING_DC.
	compatWinbinddPingDC uint32 = 31
	// In some Samba traces, raw cmd 44 is WINBINDD_GETUSERSIDS.
	compatWinbinddGetUserSIDs uint32 = 44
	// In some Samba traces, raw cmd 45 is WINBINDD_GETUSERDOMGROUPS.
	compatWinbinddGetUserDomGroups uint32 = 45
	// In some Samba traces, raw cmd 46 is WINBINDD_GETSIDALIASES.
	compatWinbinddGetSidAliases uint32 = 46
	// Some newer captures use raw cmd 47 for the same request.
	compatWinbinddGetSidAliasesV2 uint32 = 47
)

func (r *reportOutput) printPacketSummaryList(label string, packets []comparePacket) {
	for _, pkt := range packets {
		cmdDesc := fmt.Sprintf("%d (%s)", pkt.cmd, pkt.cmdName)
		r.printf("  %s packet %d: op=%s len=%d cmd=%s line=%d\n", label, pkt.packetNum, pkt.op, pkt.length, cmdDesc, pkt.line)
	}
}

// countValidPackets counts how many packets will be displayed (not filtered out).
// This is used to display the total count at the beginning and to number packets correctly.
func countValidPackets(meta traceMetadata, packets []stracePacket, filter map[int]bool, waitForFirstWrite bool, filterText bool) int {
	count := 0
	var lastWriteWasELF bool
	var foundFirstWrite bool
	var validPacketNum int // Counter for valid packets only

	for i := 0; i < len(packets); i++ {
		pkt := packets[i]

		data := pkt.data

		// Check for early-filtered read packets
		if pkt.op == "read" {
			if isELFMagic(data) {
				continue
			}
			if filterText && isTextLikeData(data) && !isValidWinbindResponse(data) {
				continue
			}
		}

		// Try to coalesce packets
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

		// Decode request to get cmd if this is a write packet
		var shouldShow bool
		if pkt.op == "write" {
			foundFirstWrite = true
			lastWriteWasELF = isELFMagic(data)
			if lastWriteWasELF {
				continue
			}
			if req, err := protocol.ParseRequest(data); err == nil {
				if _, sidebandUntil := appendRequestSideband(meta, packets, i, data, req); sidebandUntil > consumedUntil {
					consumedUntil = sidebandUntil
				}
				shouldShow = true // Write packets passed packet filter, consider them valid for counting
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
			shouldShow = true
		}

		if consumedUntil > i {
			i = consumedUntil
		}

		if shouldShow {
			// Increment valid packet counter BEFORE filter check
			validPacketNum++

			// Apply packet filter as the final gate
			if len(filter) > 0 && !filter[validPacketNum] {
				continue
			}
			count++
		}
	}

	return count
}

type uidGidInfo struct {
	uid uint32
	gid uint32
}

// isELFMagic returns true if the data starts with the ELF magic bytes (\177ELF = 0x7F 0x45 0x4C 0x46).
func isELFMagic(data []byte) bool {
	if len(data) < 4 {
		return false
	}
	return data[0] == 0x7F && data[1] == 0x45 && data[2] == 0x4C && data[3] == 0x46
}

// isEmptyRead returns true if the data is empty (0 bytes).
func isEmptyRead(data []byte) bool {
	return len(data) == 0
}

// isTextLikeData returns true if the data looks like plain text (mostly printable ASCII or whitespace).
// Returns false if it contains too many non-printable bytes, indicating binary data.
func isTextLikeData(data []byte) bool {
	if len(data) == 0 {
		return true
	}

	printableCount := 0
	for _, b := range data {
		// Check for printable ASCII (32-126), common whitespace (9, 10, 13), or null terminator (0)
		if (b >= 32 && b <= 126) || b == 9 || b == 10 || b == 13 || b == 0 {
			printableCount++
		}
	}

	// Consider it text-like if more than 95% of bytes are printable
	threshold := (len(data) * textLikePercentThreshold) / 100
	return printableCount > threshold
}

// isValidWinbindResponse checks if a read packet looks like a valid winbind response.
// A valid response should start with a length field that matches the data size,
// and have a StructVersion field (bytes 4-7) that is a reasonable value (typically 2).
func isValidWinbindResponse(data []byte) bool {
	if len(data) < 8 {
		return false
	}

	// Parse the declared length (first 4 bytes, little-endian)
	declaredLen := binary.LittleEndian.Uint32(data[0:4])

	// The declared length should be close to the actual data length (allow some variance)
	// Winbind responses should have declared length within reason of actual data
	if declaredLen < 8 || declaredLen > uint32(len(data))+responseLengthSlackBytes {
		return false
	}

	// Parse StructVersion (bytes 4-7, little-endian)
	structVersion := binary.LittleEndian.Uint32(data[4:8])

	// Valid winbind responses typically have StructVersion of 2, but allow 0-3 for other protocol versions
	if structVersion > 3 {
		return false
	}

	return true
}

func collectCommonUIDGID(meta traceMetadata, packets []stracePacket) *uidGidInfo {
	var common *uidGidInfo
	for i := 0; i < len(packets); i++ {
		pkt := packets[i]
		if pkt.op != "write" {
			continue
		}
		data := pkt.data
		declaredLen, ok := packetDeclaredLength(data)
		consumedUntil := i
		if ok && int(declaredLen) > len(data) {
			data, consumedUntil = appendFollowingPackets(packets, i, int(declaredLen))
			if len(data) != int(declaredLen) {
				i = consumedUntil
				continue
			}
		}
		if consumedUntil > i {
			i = consumedUntil
		}

		req, err := protocol.ParseRequest(data)
		if err != nil {
			continue
		}
		if merged, sidebandUntil := appendRequestSideband(meta, packets, i, data, req); sidebandUntil > consumedUntil {
			data = merged
			consumedUntil = sidebandUntil
			i = consumedUntil
			req, err = protocol.ParseRequest(data)
			if err != nil {
				continue
			}
		}
		if common == nil {
			common = &uidGidInfo{uid: req.UID, gid: req.GID}
			continue
		}
		if common.uid != req.UID || common.gid != req.GID {
			return nil
		}
	}
	return common
}

func packetDeclaredLength(data []byte) (uint32, bool) {
	if len(data) < 4 {
		return 0, false
	}
	declared := binary.LittleEndian.Uint32(data[0:4])
	if declared < 24 || declared > protocol.WINBINDD_MAX_EXTRA_DATA+traceFrameAllowanceBytes {
		return 0, false
	}
	return declared, true
}

func appendFollowingPackets(packets []stracePacket, start int, targetLen int) ([]byte, int) {
	data := make([]byte, len(packets[start].data))
	copy(data, packets[start].data)
	consumedUntil := start
	for j := start + 1; j < len(packets) && packets[j].op == packets[start].op; j++ {
		data = append(data, packets[j].data...)
		consumedUntil = j
		if len(data) >= targetLen {
			break
		}
	}
	return data, consumedUntil
}

func (r *reportOutput) warnPacketAppendFailure(packetNum int, op string, expectedLen int, actualLen int) {
	red := color.New(color.FgRed)
	msg := fmt.Sprintf("  WARN: packet %d (%s) expected len=%d, collected len=%d after append attempt\n", packetNum, op, expectedLen, actualLen)
	r.printStyled(red, msg)
}

// parsePacketFilter parses a packet filter string like "1,3,6-9" into a map of packet numbers.
// Returns an empty map if filter is empty (meaning all packets are accepted).
func parsePacketFilter(filter string) (map[int]bool, error) {
	if strings.TrimSpace(filter) == "" {
		return make(map[int]bool), nil
	}

	result := make(map[int]bool)
	parts := strings.Split(filter, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			// Parse range like "6-9"
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				return nil, fmt.Errorf("invalid range: %q", part)
			}

			start, err := strconv.Atoi(strings.TrimSpace(rangeParts[0]))
			if err != nil {
				return nil, fmt.Errorf("invalid range start in %q: %w", part, err)
			}

			end, err := strconv.Atoi(strings.TrimSpace(rangeParts[1]))
			if err != nil {
				return nil, fmt.Errorf("invalid range end in %q: %w", part, err)
			}

			if start < 1 || end < 1 {
				return nil, fmt.Errorf("packet numbers must be >= 1")
			}

			if start > end {
				return nil, fmt.Errorf("invalid range %d-%d: start > end", start, end)
			}

			for i := start; i <= end; i++ {
				result[i] = true
			}
		} else {
			// Parse single number
			num, err := strconv.Atoi(part)
			if err != nil {
				return nil, fmt.Errorf("invalid packet number: %q", part)
			}

			if num < 1 {
				return nil, fmt.Errorf("packet numbers must be >= 1")
			}

			result[num] = true
		}
	}

	return result, nil
}

// parseCommandFilter parses a command filter string like "0,18" into a map of command numbers.
// Returns an empty map if filter is empty (meaning all commands are accepted).
func parseCommandFilter(filter string) (map[uint32]bool, error) {
	if strings.TrimSpace(filter) == "" {
		return make(map[uint32]bool), nil
	}

	result := make(map[uint32]bool)
	parts := strings.Split(filter, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		num, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid command number: %q", part)
		}

		result[uint32(num)] = true
	}

	return result, nil
}

// parseIgnoreCmdMismatchFilter parses a command ID list with optional ranges,
// such as "46,100-105", into a map keyed by cmd ID.
func parseIgnoreCmdMismatchFilter(filter string) (map[uint32]bool, error) {
	if strings.TrimSpace(filter) == "" {
		return make(map[uint32]bool), nil
	}

	result := make(map[uint32]bool)
	parts := strings.Split(filter, ",")

	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				return nil, fmt.Errorf("invalid range: %q", part)
			}

			start, err := strconv.ParseUint(strings.TrimSpace(rangeParts[0]), 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid range start in %q: %w", part, err)
			}

			end, err := strconv.ParseUint(strings.TrimSpace(rangeParts[1]), 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid range end in %q: %w", part, err)
			}

			if start > end {
				return nil, fmt.Errorf("invalid range %d-%d: start > end", start, end)
			}

			for i := start; i <= end; i++ {
				result[uint32(i)] = true
			}
			continue
		}

		num, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("invalid command number: %q", part)
		}
		result[uint32(num)] = true
	}

	return result, nil
}
