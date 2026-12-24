// Package stracedecode parses, decodes, compares, and replays wbinfo strace recordings.
package stracedecode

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
	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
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

// Main wires the Cobra CLI, dispatches parsing/decoding, and returns the exit code.
//
//nolint:nonamedreturns // Named return lets deferred panic recovery set exitCode = 1.
func Main() (exitCode int) {
	logger := logging.NewStartupLogger(false)
	defer func() {
		if recovered := recover(); recovered != nil {
			_, _ = fmt.Fprintf(os.Stderr, "strace-decode: unexpected panic: %v\n", recovered)
			exitCode = 1
		}
		logger.DrainStartup()
	}()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := newCommand(logger).ExecuteContext(ctx); err != nil {
		return 1
	}
	return 0
}

func decoderContext(cmd *cobra.Command) context.Context {
	if cmd != nil && cmd.Context() != nil {
		return cmd.Context()
	}
	return context.Background()
}

type decoderFlags struct {
	filePath                string
	refFilePath             string
	packetFilter            string
	cmdFilter               string
	ignoreCmdMismatchFilter string
	noWaitForWrite          bool
	enableTextFilter        bool
	dumpPacketHex           bool
	replay                  replayOptions
}

func newCommand(appLogger *logging.Logger) *decoderCommand {
	opts := &decoderFlags{replay: replayOptions{logger: appLogger, timeout: defaultReplayTimeout}}
	rootCmd := &cobra.Command{
		Use:   "strace-decode",
		Short: "Decode wbinfo strace recordings",
	}
	command := &decoderCommand{Command: rootCmd}
	showCmd := opts.newShowCommand(command)
	compareCmd := opts.newCompareCommand(command)
	liveTestCmd := opts.newLiveTestCommand(command)

	rootCmd.PersistentFlags().StringVar(&opts.filePath, "file", "", "Path to the strace recording file")
	rootCmd.PersistentFlags().StringVar(&opts.packetFilter, "packet", "", "Filter packets by number (e.g., '1,3,6-9')")
	rootCmd.PersistentFlags().StringVar(&opts.cmdFilter, "cmd", "", "Filter by command number (e.g., '0,18')")
	rootCmd.PersistentFlags().StringVar(&opts.ignoreCmdMismatchFilter, "ignore-cmd-mismatch", "", "Do not halt on response mismatches for these cmd IDs (e.g., '46,100-105'); mismatches are logged and execution continues")
	rootCmd.PersistentFlags().BoolVar(&opts.noWaitForWrite, "no-wait-for-write", false, "Show reads before the first write syscall")
	rootCmd.PersistentFlags().BoolVar(&opts.enableTextFilter, "text-filter", false, "Filter out text-like read data")
	rootCmd.PersistentFlags().BoolVar(&opts.dumpPacketHex, "dump-packet", false, "Print full packet hexdumps in decode output")
	compareCmd.Flags().StringVar(&opts.refFilePath, "ref-file", "", "Path to the reference strace recording file")
	liveTestCmd.Flags().StringVar(&opts.replay.socket, "socket", "", "Explicit absolute Unix socket to replay against (mutually exclusive with --config)")
	liveTestCmd.Flags().StringVar(&opts.replay.config, "config", "", "Explicit configuration supplying the replay socket; invalid files fail without fallback")
	liveTestCmd.Flags().DurationVar(&opts.replay.timeout, "timeout", defaultReplayTimeout, "Dial and per-request I/O budget (positive, at most 1m)")
	liveTestCmd.Flags().BoolVar(&opts.replay.allowSensitive, "allow-sensitive-replay", false, "Explicitly permit credential-bearing or ambiguous commands; output stays redacted and requests are never retried")

	rootCmd.AddCommand(showCmd, compareCmd, liveTestCmd)
	return command
}

func (opts *decoderFlags) newShowCommand(command *decoderCommand) *cobra.Command {
	return &cobra.Command{
		Use:   "show",
		Short: "Show decoded strace recording",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.filePath) == "" {
				return errors.New("--file is required")
			}
			filter, cmdNums, _, err := parseDecoderFilters(opts.packetFilter, opts.cmdFilter, opts.ignoreCmdMismatchFilter)
			if err != nil {
				return err
			}
			report := &reportOutput{out: command.reportWriter(), dumpPacketHex: opts.dumpPacketHex}
			reportErr := report.run(decoderContext(cmd), opts.filePath, filter, cmdNums, !opts.noWaitForWrite, opts.enableTextFilter)
			return finishDecoderReport(cmd, report, reportErr)
		},
	}
}

func (opts *decoderFlags) newCompareCommand(command *decoderCommand) *cobra.Command {
	return &cobra.Command{
		Use:   "compare",
		Short: "Compare two strace recordings",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.filePath) == "" {
				return errors.New("--file is required")
			}
			if strings.TrimSpace(opts.refFilePath) == "" {
				return errors.New("--ref-file is required")
			}
			filter, cmdNums, _, err := parseDecoderFilters(opts.packetFilter, opts.cmdFilter, opts.ignoreCmdMismatchFilter)
			if err != nil {
				return err
			}
			report := &reportOutput{out: command.reportWriter(), dumpPacketHex: opts.dumpPacketHex}
			reportErr := report.compareStrace(decoderContext(cmd), opts.refFilePath, opts.filePath, filter, cmdNums, !opts.noWaitForWrite, opts.enableTextFilter)
			return finishDecoderReport(cmd, report, reportErr)
		},
	}
}

func (opts *decoderFlags) newLiveTestCommand(command *decoderCommand) *cobra.Command {
	return &cobra.Command{
		Use:          "live-test",
		Short:        "Test live winbind against reference strace",
		Long:         "Send requests from strace to the live winbind pipe and compare responses against the reference strace",
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(opts.filePath) == "" {
				return errors.New("--file is required")
			}
			filter, cmdNums, ignoreCmdMismatches, err := parseDecoderFilters(opts.packetFilter, opts.cmdFilter, opts.ignoreCmdMismatchFilter)
			if err != nil {
				return err
			}
			report := &reportOutput{out: command.reportWriter(), dumpPacketHex: opts.dumpPacketHex}
			return report.liveTest(
				decoderContext(cmd), opts.replay, opts.filePath, filter, cmdNums, !opts.noWaitForWrite, opts.enableTextFilter, ignoreCmdMismatches,
			)
		},
	}
}

func parseDecoderFilters(packet, command, ignore string) (rangeFilter[int], map[uint32]bool, rangeFilter[uint32], error) {
	filter, err := parsePacketFilter(packet)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid --packet filter: %w", err)
	}
	cmdNums, err := parseCommandFilter(command)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid --cmd filter: %w", err)
	}
	ignored, err := parseIgnoreCmdMismatchFilter(ignore)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid --ignore-cmd-mismatch: %w", err)
	}
	return filter, cmdNums, ignored, nil
}

func finishDecoderReport(cmd *cobra.Command, report *reportOutput, err error) error {
	if report.err != nil || traceLoadCanceled(err) {
		cmd.SilenceUsage = true
	}
	return err
}

func traceLoadCanceled(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// run loads the strace file and prints decoded packet details, optionally filtered.
func (r *reportOutput) run(ctx context.Context, path string, filter rangeFilter[int], cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool) error {
	if ctx == nil {
		ctx = context.Background()
	}
	args, packets, err := parseStrace(ctx, path)
	if err != nil {
		return err
	}
	meta := recordingMetadata(args, packets)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("load trace %s: %w", path, ctxErr)
	}

	if len(args) > 0 {
		r.printInvocation(agentWBInfo, args)
	}
	if r.err != nil {
		return r.err
	}

	selection := showSelection{
		packets: filter, commands: cmdFilter,
		waitForFirstWrite: waitForFirstWrite, filterText: filterText,
	}
	count := 0
	for range selection.scan(meta, packets, false) {
		count++
	}
	r.printf("packets: %d\n", count)
	if r.err != nil {
		return r.err
	}

	commonIDs := collectCommonUIDGID(meta, packets)
	if commonIDs != nil {
		r.printf("common uid/gid: uid=%d gid=%d\n", commonIDs.uid, commonIDs.gid)
	}

	if r.err != nil {
		return r.err
	}
	for pkt := range selection.scan(meta, packets, true) {
		if pkt.isWarning() {
			r.warnPacketAppendFailure(pkt.number, pkt.op, pkt.expectedLen, len(pkt.data))
		} else {
			r.printShowPacket(meta, pkt, commonIDs)
		}
		if r.err != nil {
			break
		}
	}
	return r.err
}

func (r *reportOutput) printShowPacket(meta traceMetadata, pkt showPacket, commonIDs *uidGidInfo) {
	var opText string
	if pkt.op == dirWrite {
		opText = color.New(color.Bold, color.Underline).Sprint("TX") + " " + color.New(color.FgGreen).Sprint("(write)")
	} else {
		opText = color.New(color.Bold, color.Underline).Sprint("RX") + " " + color.New(color.FgBlue).Sprint("(read)")
	}
	r.printf("\npacket %d: %s fd=3 len=%d line=%d\n", pkt.number, opText, len(pkt.data), pkt.line)
	switch pkt.op {
	case dirWrite:
		if err := r.decodeRequest(meta, pkt.data, commonIDs); err != nil {
			r.printf("  decode error: %v\n", err)
		}
	case dirRead:
		if err := r.decodeResponse(meta, pkt.data, pkt.cmd, pkt.cmdName); err != nil {
			r.printf("  decode error: %v\n", err)
		}
	}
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
	if declaredLen < 8 || uint64(declaredLen) > uint64(len(data))+responseLengthSlackBytes {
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
		if packets[i].op != dirWrite {
			continue
		}
		req, consumedUntil := readIdentityRequest(meta, packets, i)
		i = consumedUntil
		if req == nil {
			continue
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

func readIdentityRequest(meta traceMetadata, packets []stracePacket, start int) (*protocol.WinbinddRequest, int) {
	data := packets[start].data
	consumedUntil := start
	if declaredLen, ok := packetDeclaredLength(data); ok && int(declaredLen) > len(data) {
		data, consumedUntil = appendFollowingPackets(packets, start, int(declaredLen))
		if len(data) != int(declaredLen) {
			return nil, consumedUntil
		}
	}
	req, err := protocol.ParseRequest(data)
	if err != nil {
		return nil, consumedUntil
	}
	merged, sidebandUntil := appendRequestSideband(meta, packets, consumedUntil, data, req)
	if sidebandUntil <= consumedUntil {
		return req, consumedUntil
	}
	req, err = protocol.ParseRequest(merged)
	if err != nil {
		return nil, sidebandUntil
	}
	return req, sidebandUntil
}

func packetDeclaredLength(data []byte) (uint32, bool) {
	if len(data) < 4 {
		return 0, false
	}
	declared := binary.LittleEndian.Uint32(data[0:4])
	if declared < 24 || declared > protocol.WinbindMaxExtraData+traceFrameAllowanceBytes {
		return 0, false
	}
	return declared, true
}

func appendFollowingPackets(packets []stracePacket, start int, targetLen int) ([]byte, int) {
	data := append(make([]byte, 0, max(len(packets[start].data), targetLen)), packets[start].data...)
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

func parsePacketFilter(filter string) (rangeFilter[int], error) {
	var result rangeFilter[int]
	for part := range strings.SplitSeq(filter, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		interval, err := parseFilterInterval(part, "packet", parsePacketNumber)
		if err != nil {
			return nil, err
		}
		result = append(result, interval)
	}

	return result.normalize(), nil
}

func parsePacketNumber(value string) (int, error) {
	number, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("parse packet number: %w", err)
	}
	if number < 1 {
		return 0, errors.New("packet numbers must be >= 1")
	}
	return number, nil
}

func parseFilterInterval[T int | uint32](part, kind string, parse func(string) (T, error)) (filterInterval[T], error) {
	start, end, hasRange := strings.Cut(part, "-")
	if !hasRange {
		number, err := parse(part)
		if err != nil {
			return filterInterval[T]{}, fmt.Errorf("invalid %s number %q: %w", kind, part, err)
		}
		return filterInterval[T]{first: number, last: number}, nil
	}
	if strings.Contains(end, "-") {
		return filterInterval[T]{}, fmt.Errorf("invalid range: %q", part)
	}
	first, err := parse(strings.TrimSpace(start))
	if err != nil {
		return filterInterval[T]{}, fmt.Errorf("invalid range start in %q: %w", part, err)
	}
	last, err := parse(strings.TrimSpace(end))
	if err != nil {
		return filterInterval[T]{}, fmt.Errorf("invalid range end in %q: %w", part, err)
	}
	if first > last {
		return filterInterval[T]{}, fmt.Errorf("invalid range %d-%d: start > end", first, last)
	}
	return filterInterval[T]{first: first, last: last}, nil
}

// parseCommandFilter parses a command filter string like "0,18" into a map of command numbers.
// Returns an empty map if filter is empty (meaning all commands are accepted).
func parseCommandFilter(filter string) (map[uint32]bool, error) {
	if strings.TrimSpace(filter) == "" {
		return make(map[uint32]bool), nil
	}

	result := make(map[uint32]bool)
	parts := strings.SplitSeq(filter, ",")

	for part := range parts {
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

func parseIgnoreCmdMismatchFilter(filter string) (rangeFilter[uint32], error) {
	var result rangeFilter[uint32]
	for part := range strings.SplitSeq(filter, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}

		interval, err := parseFilterInterval(part, "command", func(value string) (uint32, error) {
			number, err := strconv.ParseUint(value, 10, 32)
			if err != nil {
				return 0, fmt.Errorf("parse 32-bit command number: %w", err)
			}
			return uint32(number), nil
		})
		if err != nil {
			return nil, err
		}
		result = append(result, interval)
	}

	return result.normalize(), nil
}
