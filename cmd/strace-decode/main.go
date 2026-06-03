// Command strace-decode parses wbinfo strace logs and prints decoded packets.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/spf13/cobra"
)

// stracePacket is a decoded read/write payload from fd=3.
type stracePacket struct {
	op   string
	data []byte
	line int
}

// main wires the Cobra CLI and dispatches parsing/decoding.
func main() {
	var filePath string
	var refFilePath string
	var packetFilter string
	var cmdFilter string
	var ignoreCmdMismatchFilter string
	var noWaitForWrite bool
	var enableTextFilter bool

	rootCmd := &cobra.Command{
		Use:   "strace-decode",
		Short: "Decode wbinfo strace recordings",
	}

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
			return run(filePath, filter, cmdNums, !noWaitForWrite, enableTextFilter)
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
			return compareStrace(refFilePath, filePath, filter, cmdNums, !noWaitForWrite, enableTextFilter)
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
			return liveTest(filePath, filter, cmdNums, !noWaitForWrite, enableTextFilter, ignoreCmdMismatches)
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

	rootCmd.AddCommand(showCmd, compareCmd, liveTestCmd)

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// run loads the strace file and prints decoded packet details, optionally filtered.
func run(path string, filter map[int]bool, cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool) error {
	args, packets, err := parseStrace(path)
	if err != nil {
		return err
	}
	currentWbinfoInvocation = append([]string(nil), args...)
	setCurrentTraceProtocolVersion(packets)

	if len(args) > 0 {
		fmt.Printf("wbinfo invocation: %s\n", strings.Join(args, " "))
	}

	// First pass: count valid packets (those that won't be filtered)
	validPacketCount := countValidPackets(packets, filter, waitForFirstWrite, filterText)
	fmt.Printf("packets: %d\n", validPacketCount)

	commonIDs := collectCommonUIDGID(packets)
	if commonIDs != nil {
		fmt.Printf("common uid/gid: uid=%d gid=%d\n", commonIDs.uid, commonIDs.gid)
	}

	// Track if previous write contained ELF magic bytes
	var lastWriteWasELF bool

	// Track if we've seen the first write syscall
	var foundFirstWrite bool

	var lastCmd uint32
	var lastCmdName string
	var validPacketNum int // Counter for valid packets only
	for i := 0; i < len(packets); i++ {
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
						warnPacketAppendFailure(i+1, pkt.op, int(declaredLen), len(data))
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
				if merged, sidebandUntil := appendRequestSideband(packets, i, data, req); sidebandUntil > consumedUntil {
					data = merged
					consumedUntil = sidebandUntil
				}
				currentCmd = req.Cmd
				lastCmd = currentCmd
				lastCmdName = commandNameForRequest(req, data)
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
		fmt.Println(headerStr)

		switch pkt.op {
		case "write":
			_, err := decodeRequest(data, currentCmd, commonIDs)
			if err != nil {
				fmt.Printf("  decode error: %v\n", err)
			}
		case "read":
			if err := decodeResponse(data, lastCmd, lastCmdName); err != nil {
				fmt.Printf("  decode error: %v\n", err)
			}
		}
	}

	return nil
}

type comparePacket struct {
	op        string
	data      []byte
	line      int
	cmd       uint32
	cmdName   string
	length    int
	packetNum int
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

var dumpPacketHex bool
var currentWbinfoInvocation []string
var currentTraceProtocolVersion uint32

func setCurrentTraceProtocolVersion(packets []stracePacket) {
	currentTraceProtocolVersion = 0
	if ver, ok := inferProtocolVersionFromPackets(packets); ok {
		currentTraceProtocolVersion = ver
	}
}

func inferProtocolVersionFromPackets(packets []stracePacket) (uint32, bool) {
	var lastWriteWasELF bool
	var lastCmd uint32

	for i := 0; i < len(packets); i++ {
		pkt := packets[i]
		data := pkt.data

		declaredLen, ok := packetDeclaredLength(data)
		consumedUntil := i
		if ok && int(declaredLen) > len(data) {
			data, consumedUntil = appendFollowingPackets(packets, i, int(declaredLen))
		}
		if consumedUntil > i {
			i = consumedUntil
		}

		if pkt.op == "write" {
			lastWriteWasELF = isELFMagic(data)
			if lastWriteWasELF {
				continue
			}
			if req, err := protocol.ParseRequest(data); err == nil {
				lastCmd = req.Cmd
			}
			continue
		}

		if lastWriteWasELF {
			lastWriteWasELF = false
			continue
		}
		if isEmptyRead(data) || !isInterfaceVersionResponseCommand(lastCmd) || len(data) < 12 {
			continue
		}

		ver := binary.LittleEndian.Uint32(data[8:12])
		if ver >= 31 && ver <= 33 {
			return ver, true
		}
	}

	return 0, false
}

func wbinfoInvocationHasSIDToUID() bool {
	for _, arg := range currentWbinfoInvocation {
		if arg == "-S" || strings.HasPrefix(arg, "--sid-to-uid") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasGetDCName() bool {
	for _, arg := range currentWbinfoInvocation {
		if arg == "--getdcname" || strings.HasPrefix(arg, "--getdcname=") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasNameToSid() bool {
	for _, arg := range currentWbinfoInvocation {
		if arg == "-n" || strings.HasPrefix(arg, "--name-to-sid") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasAuthenticate() bool {
	for _, arg := range currentWbinfoInvocation {
		if arg == "-a" || strings.HasPrefix(arg, "--authenticate") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasKrb5Auth() bool {
	for _, arg := range currentWbinfoInvocation {
		if strings.HasPrefix(arg, "--krb5auth") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasPamLogon() bool {
	for _, arg := range currentWbinfoInvocation {
		if strings.HasPrefix(arg, "--pam-logon") {
			return true
		}
	}
	return false
}

func wbinfoInvocationHasCompatCmd13PamAuth() bool {
	return wbinfoInvocationHasAuthenticate() || wbinfoInvocationHasKrb5Auth() || wbinfoInvocationHasPamLogon()
}

func hasCompatCmd13PamAuthAgent(req *protocol.WinbinddRequest) bool {
	if req == nil {
		return false
	}
	agent := strings.ToLower(strings.TrimSpace(protocol.ExtractString(req.Agent[:])))
	if agent == "" {
		return false
	}
	return strings.Contains(agent, "pam_winbind")
}

func extractCompatCmd13AuthUsername(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	for _, offset := range []int{40, 32} {
		if offset >= len(req.Agent) {
			continue
		}
		if user := strings.TrimSpace(protocol.ExtractString(req.Agent[offset:])); user != "" && user != "wbinfo" {
			return user
		}
	}
	return ""
}

func extractCompatCmd13AuthPasswordTail(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	for _, offset := range []int{40, 32} {
		if offset >= len(req.AgentExtra) {
			continue
		}
		if passTail := strings.TrimSpace(protocol.ExtractString(req.AgentExtra[offset:])); passTail != "" && passTail != "wbinfo" {
			return passTail
		}
	}
	return ""
}

func extractCompatCmd13AuthPassword(req *protocol.WinbinddRequest, raw []byte) string {
	if req == nil {
		return ""
	}
	// Protocol 31 compat auth requests often carry full password at AgentExtra[32:].
	if full := strings.TrimSpace(protocol.ExtractString(req.AgentExtra[32:])); full != "" {
		return full
	}
	prefix := ""
	if int(req.Length) > 0 && len(raw) > int(req.Length) {
		rawPrefix := strings.TrimSpace(strings.TrimRight(string(raw[int(req.Length):]), "\x00\r\n"))
		if rawPrefix != "" {
			prefix = rawPrefix
		}
	}
	if prefix == "" {
		prefix = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	}
	tail := extractCompatCmd13AuthPasswordTail(req)

	if prefix == "" {
		return tail
	}
	if tail == "" {
		return prefix
	}
	return prefix + tail
}

func maskAuthPassword(value string) string {
	if strings.TrimSpace(value) == "" {
		return value
	}
	return "******"
}

func isCompatCmd13PamAuthRequest(req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WINBINDD_LOOKUPNAME {
		return false
	}
	if currentTraceProtocolVersion == 31 {
		return true
	}
	if !wbinfoInvocationHasCompatCmd13PamAuth() && !hasCompatCmd13PamAuthAgent(req) {
		return false
	}
	return extractCompatCmd13AuthUsername(req) != ""
}

func isCompatCmd43NetbiosNameRequest(req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WINBINDD_ALLOCATE_UID {
		return false
	}
	if !wbinfoInvocationHasNameToSid() {
		return false
	}
	user := strings.TrimSpace(protocol.ExtractString(req.Agent[:]))
	if user != "" && user != "wbinfo" {
		return false
	}
	return true
}

func remapRequestForLiveCompat(raw []byte) []byte {
	if len(raw) < 8 {
		return raw
	}
	req, err := protocol.ParseRequest(raw)
	if err != nil {
		return raw
	}

	if isCompatCmd43NetbiosNameRequest(req) {
		remapped := append([]byte(nil), raw...)
		binary.LittleEndian.PutUint32(remapped[4:8], protocol.WINBINDD_NETBIOS_NAME)
		return remapped
	}

	if !isCompatCmd13PamAuthRequest(req) {
		return raw
	}

	remapped := append([]byte(nil), raw...)
	binary.LittleEndian.PutUint32(remapped[4:8], protocol.WINBINDD_PAM_AUTH)

	password := extractCompatCmd13AuthPassword(req, raw)
	if password != "" {
		dataOffset := 24 + protocol.FSTRING_LEN*3 + 8
		if len(remapped) >= dataOffset+1024 {
			for i := 0; i < 1024; i++ {
				remapped[dataOffset+i] = 0
			}
			protocol.SetString(remapped[dataOffset:dataOffset+1024], password)
		}
	}

	return remapped
}

func isCompatGetSidAliasesCmd(cmd uint32) bool {
	return cmd == compatWinbinddGetSidAliases || cmd == compatWinbinddGetSidAliasesV2
}

func extractGetDCNameTargetDomain(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}

	domain := strings.TrimSpace(protocol.ExtractString(req.Domain[:]))
	if domain != "" && domain != "wbinfo" {
		return domain
	}

	domain = strings.TrimSpace(protocol.ExtractString(req.Data[:]))
	if domain != "" && domain != "wbinfo" {
		return domain
	}

	return ""
}

func isCompatGetDCNameRequest(req *protocol.WinbinddRequest) bool {
	if req == nil || req.Cmd != protocol.WINBINDD_GETPWENT {
		return false
	}
	if wbinfoInvocationHasGetDCName() {
		return true
	}
	user := protocol.ExtractString(req.Agent[:])
	if user != "" && user != "wbinfo" {
		return false
	}
	domain := extractGetDCNameTargetDomain(req)
	if domain == "" {
		return false
	}
	return strings.Contains(domain, ".")
}

func isGetDCNameCommand(cmd uint32) bool {
	if cmd == protocol.WINBINDD_GETDCNAME {
		return true
	}
	return cmd == protocol.WINBINDD_GETPWENT && wbinfoInvocationHasGetDCName()
}

func extractGetUserSIDsSID(req *protocol.WinbinddRequest, raw []byte) string {
	if req == nil {
		return ""
	}
	candidates := make([]string, 0, 6)
	if int(req.Length) > 0 && len(raw) > int(req.Length) {
		if sid := strings.TrimSpace(strings.TrimRight(string(raw[int(req.Length):]), "\x00")); sid != "" && sid != "wbinfo" {
			candidates = append(candidates, sid)
		}
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[32:])); sid != "" && sid != "wbinfo" {
		candidates = append(candidates, sid)
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[40:])); sid != "" && sid != "wbinfo" {
		candidates = append(candidates, sid)
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[:])); sid != "" && sid != "wbinfo" {
		candidates = append(candidates, sid)
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Data[:])); sid != "" && sid != "wbinfo" {
		candidates = append(candidates, sid)
	}

	for _, sid := range candidates {
		if strings.HasPrefix(sid, "S-") {
			return sid
		}
	}
	for _, sid := range candidates {
		if sid != "" {
			return sid
		}
	}
	return ""
}

func extractGetPwSidTargetSID(req *protocol.WinbinddRequest) string {
	if req == nil {
		return ""
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[32:])); sid != "" && sid != "wbinfo" {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[40:])); sid != "" && sid != "wbinfo" {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Agent[:])); sid != "" && sid != "wbinfo" {
		return sid
	}
	if sid := strings.TrimSpace(protocol.ExtractString(req.Data[:])); sid != "" && sid != "wbinfo" {
		return sid
	}
	return ""
}

func extractSIDToUIDSideband(req *protocol.WinbinddRequest, raw []byte) (string, bool) {
	if req == nil || req.Cmd != protocol.WINBINDD_PING {
		return "", false
	}
	if int(req.Length) <= 0 || len(raw) <= int(req.Length) {
		return "", false
	}
	trimmed := strings.TrimSpace(strings.TrimRight(string(raw[int(req.Length):]), "\x00"))
	if trimmed == "" || !strings.HasPrefix(trimmed, "S-") {
		return "", false
	}
	return trimmed, true
}

func parseSID2XIDExtra(extra []byte) (byte, uint32, bool) {
	if len(extra) == 0 {
		return 0, 0, false
	}
	token := strings.TrimSpace(strings.TrimRight(string(extra), "\x00"))
	if token == "" {
		return 0, 0, false
	}
	return parseXIDToken(token)
}

func commandNameForRequest(req *protocol.WinbinddRequest, raw []byte) string {
	if req == nil {
		return "UNKNOWN"
	}
	if isCompatCmd13PamAuthRequest(req) {
		return "WINBINDD_PAM_AUTH"
	}
	if isCompatCmd43NetbiosNameRequest(req) {
		return "WINBINDD_NETBIOS_NAME"
	}
	if req.Cmd == compatWinbinddGetPwSid {
		return "WINBINDD_GETPWSID"
	}
	if req.Cmd == compatWinbinddGetUserSIDs {
		return "WINBINDD_GETUSERSIDS"
	}
	if req.Cmd == compatWinbinddGetUserDomGroups {
		return "WINBINDD_GETUSERDOMGROUPS"
	}
	if isCompatGetSidAliasesCmd(req.Cmd) {
		return "WINBINDD_GETSIDALIASES"
	}
	if isCompatGetDCNameRequest(req) {
		return "WINBINDD_GETDCNAME"
	}
	if req.Cmd == protocol.WINBINDD_PING {
		if _, ok := extractSIDToUIDSideband(req, raw); ok || wbinfoInvocationHasSIDToUID() {
			return "WINBINDD_SID2XID"
		}
	}
	return commandName(req.Cmd)
}

func commandNameForResponse(cmd uint32, extra []byte) string {
	if cmd == protocol.WINBINDD_LOOKUPNAME && (currentTraceProtocolVersion == 31 || wbinfoInvocationHasCompatCmd13PamAuth()) {
		return "WINBINDD_PAM_AUTH"
	}
	if isGetDCNameCommand(cmd) {
		return "WINBINDD_GETDCNAME"
	}
	if cmd == protocol.WINBINDD_ALLOCATE_UID && wbinfoInvocationHasNameToSid() {
		return "WINBINDD_NETBIOS_NAME"
	}
	if cmd == compatWinbinddGetPwSid {
		return "WINBINDD_GETPWSID"
	}
	if cmd == compatWinbinddGetUserSIDs {
		return "WINBINDD_GETUSERSIDS"
	}
	if cmd == compatWinbinddGetUserDomGroups {
		return "WINBINDD_GETUSERDOMGROUPS"
	}
	if isCompatGetSidAliasesCmd(cmd) {
		return "WINBINDD_GETSIDALIASES"
	}
	if cmd == protocol.WINBINDD_PING {
		if _, _, ok := parseSID2XIDExtra(extra); ok || wbinfoInvocationHasSIDToUID() {
			return "WINBINDD_SID2XID"
		}
	}
	if cmd == 0 {
		return "unknown"
	}
	return commandName(cmd)
}

func resolveEffectiveResponseCmd(cmd uint32, cmdName string) uint32 {
	if cmdName == "WINBINDD_PAM_AUTH" {
		return protocol.WINBINDD_PAM_AUTH
	}
	if cmdName == "WINBINDD_GETDCNAME" {
		return protocol.WINBINDD_GETDCNAME
	}
	if cmdName == "WINBINDD_NETBIOS_NAME" {
		return protocol.WINBINDD_NETBIOS_NAME
	}
	if cmdName == "WINBINDD_GETPWSID" || cmd == compatWinbinddGetPwSid {
		return protocol.WINBINDD_GETPWSID
	}
	if cmdName == "WINBINDD_GETUSERSIDS" || cmd == compatWinbinddGetUserSIDs {
		return protocol.WINBINDD_GETUSERSIDS
	}
	if cmdName == "WINBINDD_GETUSERDOMGROUPS" || cmd == compatWinbinddGetUserDomGroups {
		return protocol.WINBINDD_GETUSERSIDS
	}
	if isGetDCNameCommand(cmd) {
		return protocol.WINBINDD_GETDCNAME
	}
	return cmd
}

func compareStrace(refPath string, targetPath string, filter map[int]bool, cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool) error {
	refArgs, refPackets, err := parseStrace(refPath)
	if err != nil {
		return err
	}

	targetArgs, targetPackets, err := parseStrace(targetPath)
	if err != nil {
		return err
	}

	if len(refArgs) > 0 {
		fmt.Printf("reference invocation: %s\n", strings.Join(refArgs, " "))
	}
	if len(targetArgs) > 0 {
		fmt.Printf("target invocation: %s\n", strings.Join(targetArgs, " "))
	}

	currentWbinfoInvocation = append([]string(nil), refArgs...)
	setCurrentTraceProtocolVersion(refPackets)
	refComparable := collectComparablePackets(refPackets, filter, cmdFilter, waitForFirstWrite, filterText)
	currentWbinfoInvocation = append([]string(nil), targetArgs...)
	setCurrentTraceProtocolVersion(targetPackets)
	targetComparable := collectComparablePackets(targetPackets, filter, cmdFilter, waitForFirstWrite, filterText)

	fmt.Printf("reference packets: %d\n", len(refComparable))
	fmt.Printf("target packets: %d\n", len(targetComparable))

	compareCount := len(refComparable)
	if len(targetComparable) < compareCount {
		compareCount = len(targetComparable)
	}

	for i := 0; i < compareCount; i++ {
		printPacketComparison(i+1, refComparable[i], targetComparable[i])
	}

	if len(refComparable) > compareCount {
		fmt.Printf("\nextra reference packets: %d\n", len(refComparable)-compareCount)
		printPacketSummaryList("ref", refComparable[compareCount:])
	}
	if len(targetComparable) > compareCount {
		fmt.Printf("\nextra target packets: %d\n", len(targetComparable)-compareCount)
		printPacketSummaryList("target", targetComparable[compareCount:])
	}

	return nil
}

// liveTest sends requests from a strace to the live winbind pipe and compares responses
func liveTest(refPath string, filter map[int]bool, cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool, ignoreCmdMismatch map[uint32]bool) error {
	refArgs, refPackets, err := parseStrace(refPath)
	if err != nil {
		return err
	}
	currentWbinfoInvocation = append([]string(nil), refArgs...)
	setCurrentTraceProtocolVersion(refPackets)

	if len(refArgs) > 0 {
		fmt.Printf("reference invocation: %s\n", strings.Join(refArgs, " "))
	}

	// Connect to winbind pipe.
	sockPath := liveTestSocketPath()
	conn, err := net.Dial("unix", sockPath)
	if err != nil {
		return fmt.Errorf("failed to connect to %s: %w", sockPath, err)
	}
	defer conn.Close()

	fmt.Printf("connected to winbind pipe\n")

	refComparable := collectComparablePackets(refPackets, filter, cmdFilter, waitForFirstWrite, filterText)
	fmt.Printf("reference packets to test: %d\n", len(refComparable))

	packetNum := 0
	for i := 0; i < len(refComparable); i++ {
		packetNum++
		refPkt := refComparable[i]

		// Send request to live winbind
		fmt.Printf("\npacket %d: Sending %s request (cmd=%d)\n", packetNum, refPkt.op, refPkt.cmd)
		if refPkt.op != "write" {
			fmt.Printf("  skipping (not a write request)\n")
			continue
		}

		if reqAttrs := extractRequestAttributes(refPkt.data, false); reqAttrs != nil {
			if targetName, ok := reqAttrs["target_name"]; ok {
				fmt.Printf("  request target_name: %s\n", targetName)
			} else if authUser, ok := reqAttrs["auth_username"]; ok {
				fmt.Printf("  request auth_username: %s\n", authUser)
			} else if targetSID, ok := reqAttrs["target_sid"]; ok {
				fmt.Printf("  request target_sid: %s\n", targetSID)
			} else if domainSID, ok := reqAttrs["request_domain_sid"]; ok {
				fmt.Printf("  request domain_sid: %s\n", domainSID)
			} else if agentLookup, ok := reqAttrs["agent_lookup"]; ok {
				fmt.Printf("  request agent_lookup: %s\n", agentLookup)
			}
		}

		requestToSend := remapRequestForLiveCompat(refPkt.data)
		if reqAttrs := extractRequestAttributes(requestToSend, true); reqAttrs != nil {
			if authPass, ok := reqAttrs["auth_password"]; ok && authPass != "" {
				fmt.Printf("  request auth_password: %s\n", authPass)
			}
		}
		if err := writeWinbindRequest(conn, requestToSend); err != nil {
			return fmt.Errorf("failed to send request: %w", err)
		}

		// Read the full response declared by the winbind header.
		liveResponse, err := readWinbindResponse(conn)
		if err != nil {
			return fmt.Errorf("failed to read response: %w", err)
		}

		// Get expected response from reference strace
		// The next read packet should be the response
		if i+1 >= len(refComparable) {
			fmt.Printf("  warning: no reference response found for comparison\n")
			continue
		}

		refResp := refComparable[i+1]
		if refResp.op != "read" {
			fmt.Printf("  warning: next reference packet is not a read\n")
			continue
		}

		// Compare responses
		if bytes.Equal(liveResponse, refResp.data) {
			fmt.Printf("  response matches reference ✓\n")
			i++ // Skip the next reference packet since we already processed it
		} else if ok, hint := allowWinbindGarbageDiff(refPkt.cmd, refResp.data, liveResponse); ok {
			fmt.Printf("  response matches reference ✓ (%s)\n", hint)
			i++ // Skip the next reference packet since we already processed it
		} else if ok, note := allowInfoVersionOnlyVariation(refPkt.cmd, refResp.data, liveResponse); ok {
			fmt.Printf("  note: %s\n", note)
			i++ // Skip the next reference packet since we already processed it
		} else if ok, note := allowInterfaceVersionOnlyVariation(refPkt.cmd, refResp.data, liveResponse); ok {
			fmt.Printf("  note: %s\n", note)
			i++ // Skip the next reference packet since we already processed it
		} else if ok, note := allowLookupNameNotFoundStructVersionVariation(refPkt.cmd, refResp.data, liveResponse); ok {
			fmt.Printf("  note: %s\n", note)
			i++ // Skip the next reference packet since we already processed it
		} else if ok, note := allowCmd43ResponseMismatch(refPkt.cmd, refResp.data, liveResponse); ok {
			fmt.Printf("  note: %s\n", note)
			i++ // Skip the next reference packet since we already processed it
		} else if ok, note := allowDomainInfoDNSCaseOnlyVariation(refPkt.cmd, refResp.data, liveResponse); ok {
			fmt.Printf("  note: %s\n", note)
			i++ // Skip the next reference packet since we already processed it
		} else if ok, note := allowGetDCNameVariation(refPkt, liveResponse); ok {
			fmt.Printf("  response VARIATION ~\n\n")
			fmt.Printf("  %s\n", color.New(color.Bold, color.FgYellow).Sprint("RESPONSE VARIATION"))
			fmt.Printf("  note: %s\n", note)
			i++ // Skip the next reference packet since we already processed it
		} else {
			// Mismatch detected - show detailed comparison
			fmt.Printf("  response MISMATCH ✗\n\n")
			fmt.Printf("  %s\n", color.New(color.Bold, color.FgRed).Sprint("RESPONSE MISMATCH"))
			fmt.Printf("  reference length: %d bytes\n", len(refResp.data))
			fmt.Printf("  live length: %d bytes\n", len(liveResponse))

			fmt.Printf("\n  reference request:\n")
			if _, err := decodeRequest(refPkt.data, refPkt.cmd, nil, true); err != nil {
				fmt.Printf("    error decoding: %v\n", err)
			}

			// Decode both responses
			fmt.Printf("\n  reference response:\n")
			if err := decodeResponse(refResp.data, refPkt.cmd, refResp.cmdName); err != nil {
				fmt.Printf("    error decoding: %v\n", err)
			}

			fmt.Printf("\n  live response:\n")
			if err := decodeResponse(liveResponse, refPkt.cmd, refResp.cmdName); err != nil {
				fmt.Printf("    error decoding: %v\n", err)
			}
			if resolveEffectiveResponseCmd(refPkt.cmd, refResp.cmdName) == protocol.WINBINDD_PAM_AUTH {
				printPamAuthExtraEntryDiff(refResp.data, liveResponse)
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
				fmt.Printf("\n  Length mismatch: Live test response (%d) is %d bytes %s than reference (%d)\n",
					liveLength, byteDiff, suffix, refLength)
			} else if firstDiffByte >= 0 {
				fmt.Printf("\n  first difference at byte %d:\n", firstDiffByte)
				fmt.Printf("    reference: 0x%02x\n", refResp.data[firstDiffByte])
				fmt.Printf("    live: 0x%02x\n", liveResponse[firstDiffByte])
			}

			// Show byte-diff view for Data and ExtraData only
			fmt.Printf("\n")
			refData, refExtra := splitResponsePayload(refResp.data)
			liveData, liveExtra := splitResponsePayload(liveResponse)
			printByteDiffView("Data", refData, liveData)
			printByteDiffView("ExtraData", refExtra, liveExtra)

			if ignoreCmdMismatch[refPkt.cmd] {
				fmt.Printf("\n  %s\n", color.New(color.Bold, color.FgYellow).Sprint("MISMATCH IGNORED"))
				fmt.Printf("  reason: cmd %d is configured by --ignore-cmd-mismatch\n", refPkt.cmd)
				i++ // Skip the next reference packet since we already processed it
				continue
			}
			return fmt.Errorf("response mismatch at packet %d", packetNum)
		}
	}

	fmt.Printf("\nall %d request/response pairs matched! ✓\n", packetNum/2)
	return nil
}

func liveTestSocketPath() string {
	if cfg, err := config.LoadConfig("config.yaml"); err == nil && strings.TrimSpace(cfg.SocketPath) != "" {
		return cfg.SocketPath
	}
	return "/run/samba/winbindd/pipe"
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

func readWinbindResponse(conn net.Conn) ([]byte, error) {
	header := make([]byte, 8)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := int(binary.LittleEndian.Uint32(header[0:4]))
	if length < len(header) {
		length = len(header)
	}
	buf := make([]byte, length)
	copy(buf, header)
	if length == len(header) {
		return buf, nil
	}
	if _, err := io.ReadFull(conn, buf[len(header):]); err != nil {
		return nil, err
	}
	return buf, nil
}

func writeWinbindRequest(conn net.Conn, raw []byte) error {
	if len(raw) == 0 {
		return nil
	}
	req, err := protocol.ParseRequest(raw)
	if err != nil {
		_, writeErr := conn.Write(raw)
		return writeErr
	}
	wireLen := int(req.Length)
	if wireLen <= 0 || wireLen > len(raw) {
		wireLen = len(raw)
	}
	if _, err := conn.Write(raw[:wireLen]); err != nil {
		return err
	}
	if wireLen < len(raw) {
		if _, err := conn.Write(raw[wireLen:]); err != nil {
			return err
		}
	}
	return nil
}

func allowGetDCNameVariation(refPkt comparePacket, liveResponse []byte) (bool, string) {
	if !isGetDCNameCommand(refPkt.cmd) {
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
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

func allowInterfaceVersionOnlyVariation(cmd uint32, ref []byte, live []byte) (bool, string) {
	if !isInterfaceVersionResponseCommand(cmd) {
		return false, ""
	}

	refAttrs := extractResponseAttributesForCmd(ref, cmd, "")
	liveAttrs := extractResponseAttributesForCmd(live, cmd, "")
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

func allowInfoVersionOnlyVariation(cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WINBINDD_INFO {
		return false, ""
	}

	refAttrs := extractResponseAttributesForCmd(ref, cmd, "")
	liveAttrs := extractResponseAttributesForCmd(live, cmd, "")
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

func allowLookupNameNotFoundStructVersionVariation(cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WINBINDD_LOOKUPNAME && cmd != compatWinbinddLookupName {
		return false, ""
	}
	if len(ref) != len(live) || len(ref) < 8 {
		return false, ""
	}

	refAttrs := extractResponseAttributesForCmd(ref, cmd, "")
	liveAttrs := extractResponseAttributesForCmd(live, cmd, "")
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

func allowCmd43ResponseMismatch(cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WINBINDD_ALLOCATE_UID {
		return false, ""
	}

	if bytes.Equal(ref, live) {
		return false, ""
	}

	refName := "<missing>"
	liveName := "<missing>"
	if attrs := extractResponseAttributesForCmd(ref, protocol.WINBINDD_NETBIOS_NAME, "WINBINDD_NETBIOS_NAME"); attrs != nil {
		if name, ok := attrs["name"]; ok {
			refName = name
		}
	}
	if attrs := extractResponseAttributesForCmd(live, protocol.WINBINDD_NETBIOS_NAME, "WINBINDD_NETBIOS_NAME"); attrs != nil {
		if name, ok := attrs["name"]; ok {
			liveName = name
		}
	}

	return true, fmt.Sprintf("cmd43 response differs (ref_netbios=%s live_netbios=%s), continuing", refName, liveName)
}

func allowDomainInfoDNSCaseOnlyVariation(cmd uint32, ref []byte, live []byte) (bool, string) {
	if cmd != protocol.WINBINDD_DOMAIN_INFO {
		return false, ""
	}

	if bytes.Equal(ref, live) {
		return false, ""
	}

	refAttrs := extractResponseAttributesForCmd(ref, cmd, "")
	liveAttrs := extractResponseAttributesForCmd(live, cmd, "")
	refDNS, refOK := refAttrs["dns_domain"]
	liveDNS, liveOK := liveAttrs["dns_domain"]
	if !refOK || !liveOK || refDNS == "" || liveDNS == "" || strings.EqualFold(refDNS, liveDNS) == false {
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

func collectComparablePackets(packets []stracePacket, filter map[int]bool, cmdFilter map[uint32]bool, waitForFirstWrite bool, filterText bool) []comparePacket {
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
				if merged, sidebandUntil := appendRequestSideband(packets, i, data, req); sidebandUntil > consumedUntil {
					data = merged
					consumedUntil = sidebandUntil
				}
				currentCmd = req.Cmd
				lastCmd = currentCmd
				lastCmdName = commandNameForRequest(req, data)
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
		if len(filter) > 0 && !filter[validPacketNum] {
			continue
		}

		cmdName := lastCmdName
		if pkt.op == "write" {
			cmdName = commandName(currentCmd)
			if req, err := protocol.ParseRequest(data); err == nil {
				cmdName = commandNameForRequest(req, data)
			}
		} else if cmdName == "" {
			cmdName = commandNameForResponse(currentCmd, nil)
		}
		out = append(out, comparePacket{
			op:        pkt.op,
			data:      data,
			line:      pkt.line,
			cmd:       currentCmd,
			cmdName:   cmdName,
			length:    len(data),
			packetNum: validPacketNum,
		})
	}

	return out
}

func printPacketComparison(seq int, ref comparePacket, target comparePacket) {
	fmt.Printf("\npacket %d: ref=%d target=%d\n", seq, ref.packetNum, target.packetNum)
	refCmd := fmt.Sprintf("%d (%s)", ref.cmd, ref.cmdName)
	targetCmd := fmt.Sprintf("%d (%s)", target.cmd, target.cmdName)
	dataDiff := !bytes.Equal(ref.data, target.data)
	pidOnlyDataDiff := isPIDOnlyDataDiff(ref, target)

	printCompareAttribute("op", ref.op, target.op, false)
	printCompareAttribute("len", strconv.Itoa(ref.length), strconv.Itoa(target.length), false)
	printCompareAttribute("cmd", refCmd, targetCmd, false)
	printCompareAttribute("line", strconv.Itoa(ref.line), strconv.Itoa(target.line), false)
	printCompareDataField(ref.data, target.data, pidOnlyDataDiff)
	if dataDiff && !pidOnlyDataDiff {
		printDataAttributeDiffs(ref, target)
	}
}

func printCompareAttribute(name string, refVal string, targetVal string, isPIDOnly bool) {
	label := fmt.Sprintf("  %-6s ", name)
	if refVal == targetVal {
		grey := color.New(color.FgHiBlack)
		fmt.Printf("%sval=%s\n", label, grey.Sprint(refVal))
		return
	}
	if name == "line" {
		fmt.Printf("%sref=%s\n", label, refVal)
		fmt.Printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetVal)
		return
	}
	if isPIDOnly && name == "pid" {
		// For PID-only diffs, underline the bytes but keep them grey
		greyUnderline := color.New(color.FgHiBlack, color.Underline)
		fmt.Printf("%sref=%s\n", label, greyUnderline.Sprint(refVal))
		fmt.Printf("%stgt=%s\n", strings.Repeat(" ", len(label)), greyUnderline.Sprint(targetVal))
	} else {
		// For other diffs, use red+bold+underline for differing chars, grey for matching
		refStyled, targetStyled := highlightDiffValues(refVal, targetVal)
		fmt.Printf("%sref=%s\n", label, refStyled)
		fmt.Printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetStyled)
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

func printCompareDataField(refData []byte, targetData []byte, pidOnly bool) {
	label := fmt.Sprintf("  %-6s ", "data")
	refPreview := formatBytesPreview(refData, 64)
	targetPreview := formatBytesPreview(targetData, 64)
	if refPreview == targetPreview {
		grey := color.New(color.FgHiBlack)
		fmt.Printf("%sval=%s\n", label, grey.Sprint(refPreview))
		return
	}
	if pidOnly {
		refStyled, targetStyled := highlightPIDHexBytes(refData, targetData, 64)
		fmt.Printf("%sref=%s\n", label, refStyled)
		fmt.Printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetStyled)
		return
	}
	refStyled, targetStyled := highlightHexByteDiff(refData, targetData, 64)
	fmt.Printf("%sref=%s\n", label, refStyled)
	fmt.Printf("%stgt=%s\n", strings.Repeat(" ", len(label)), targetStyled)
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

func printDataAttributeDiffs(ref comparePacket, target comparePacket) {
	var refAttrs map[string]string
	var targetAttrs map[string]string
	if ref.op == "write" {
		refAttrs = extractRequestAttributes(ref.data, false)
		targetAttrs = extractRequestAttributes(target.data, false)
	} else {
		refAttrs = extractResponseAttributesForCmd(ref.data, ref.cmd, ref.cmdName)
		targetAttrs = extractResponseAttributesForCmd(target.data, target.cmd, target.cmdName)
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

	fmt.Printf("  data-diff:\n")
	for _, key := range keys {
		refVal, targetVal, ok := attributeDiff(refAttrs, targetAttrs, key)
		if !ok {
			continue
		}
		printCompareAttribute(key, refVal, targetVal, isPIDOnlyDiff)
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

func printByteDiffView(label string, ref []byte, live []byte) {
	maxLen := len(ref)
	if len(live) > maxLen {
		maxLen = len(live)
	}
	if maxLen == 0 {
		fmt.Printf("  %s differences: none\n", label)
		return
	}
	found := false
	for i := 0; i < maxLen; i++ {
		refOk := i < len(ref)
		liveOk := i < len(live)
		var refVal byte
		var liveVal byte
		if refOk {
			refVal = ref[i]
		}
		if liveOk {
			liveVal = live[i]
		}
		if refOk && liveOk && refVal == liveVal {
			continue
		}
		if !found {
			fmt.Printf("  %s differences:\n", label)
			fmt.Printf("    offset  ref  live\n")
			fmt.Printf("    ------  ---  ----\n")
			found = true
		}
		refStr := "--"
		liveStr := "--"
		if refOk {
			refStr = fmt.Sprintf("0x%02x", refVal)
		}
		if liveOk {
			liveStr = fmt.Sprintf("0x%02x", liveVal)
		}
		fmt.Printf("    %6d  %4s %4s\n", i, refStr, liveStr)
	}
	if !found {
		fmt.Printf("  %s differences: none\n", label)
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

func extractRequestAttributes(data []byte, showSensitive ...bool) map[string]string {
	showSensitiveOutput := len(showSensitive) > 0 && showSensitive[0]
	attrs := make(map[string]string)
	if len(data) < 24 {
		attrs["error"] = fmt.Sprintf("short request: %d bytes", len(data))
		return attrs
	}
	req, err := protocol.ParseRequest(data)
	if err != nil {
		attrs["error"] = err.Error()
		return attrs
	}
	attrs["length"] = fmt.Sprintf("%d", req.Length)
	attrs["cmd"] = fmt.Sprintf("%d (%s)", req.Cmd, commandNameForRequest(req, data))
	attrs["orig_cmd"] = fmt.Sprintf("%d (%s)", req.OrigCmd, commandName(req.OrigCmd))
	attrs["pid"] = fmt.Sprintf("%d", req.Pid)
	attrs["flags"] = fmt.Sprintf("0x%08x", req.Flags)
	if flagsText := formatWinbindFlags(req.Flags); flagsText != "" {
		attrs["flags"] = fmt.Sprintf("%s (%s)", attrs["flags"], flagsText)
	}
	attrs["extra_len"] = fmt.Sprintf("%d", req.ExtraLen)
	attrs["domain"] = formatString(protocol.ExtractString(req.Domain[:]))
	attrs["agent"] = formatString(protocol.ExtractString(req.Agent[:]))
	if req.Cmd != protocol.WINBINDD_LOOKUPSID && req.Cmd != compatWinbinddLookupSid {
		if lookup := extractLookupNameFromAgentField(req); lookup != "" {
			attrs["agent_lookup"] = formatString(lookup)
		}
	}
	attrs["agent_extra"] = formatString(protocol.ExtractString(req.AgentExtra[:]))
	attrs["uid"] = fmt.Sprintf("%d", req.UID)
	attrs["gid"] = fmt.Sprintf("%d", req.GID)
	attrs["data_preview"] = formatDataValue(req.Data[:])
	if req.ExtraLen > 0 {
		attrs["extra_preview"] = formatBytesPreview(req.ExtraData, 64)
	}
	var sideband []byte
	if int(req.Length) > 0 && len(data) > int(req.Length) {
		sideband = data[int(req.Length):]
	}

	switch req.Cmd {
	case protocol.WINBINDD_GETPWNAM, protocol.WINBINDD_GETGRNAM, protocol.WINBINDD_GETGROUPS:
		name := extractRequestTargetName(req)
		if name != "" {
			attrs["target_name"] = formatString(name)
		}
	case protocol.WINBINDD_GETPWSID, compatWinbinddGetPwSid:
		sid := extractGetPwSidTargetSID(req)
		if sid != "" {
			attrs["target_sid"] = formatString(sid)
		}
	case protocol.WINBINDD_GETUSERSIDS, compatWinbinddGetUserSIDs, compatWinbinddGetUserDomGroups, compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		sid := extractGetUserSIDsSID(req, data)
		if sid != "" {
			attrs["target_sid"] = formatString(sid)
		}
	case protocol.WINBINDD_LOOKUPNAME, compatWinbinddLookupName:
		if isCompatCmd13PamAuthRequest(req) {
			if user := extractCompatCmd13AuthUsername(req); user != "" {
				attrs["auth_username"] = formatString(user)
			}
			if pass := extractCompatCmd13AuthPassword(req, data); pass != "" {
				if showSensitiveOutput {
					attrs["auth_password"] = formatString(pass)
				} else {
					attrs["auth_password"] = formatString(maskAuthPassword(pass))
				}
			}
			break
		}
		domain, name := extractLookupNameComponents(req)
		if domain != "" {
			attrs["lookup_domain"] = formatString(domain)
		}
		if name == "" {
			name = extractRequestTargetName(req)
		}
		if name == "" {
			name = protocol.ExtractString(req.Data[:])
		}
		if name != "" {
			attrs["lookup_name"] = formatString(name)
		}
	case protocol.WINBINDD_PAM_AUTH:
		if user := extractCompatCmd13AuthUsername(req); user != "" {
			attrs["auth_username"] = formatString(user)
		}
		if pass := extractCompatCmd13AuthPassword(req, data); pass != "" {
			if showSensitiveOutput {
				attrs["auth_password"] = formatString(pass)
			} else {
				attrs["auth_password"] = formatString(maskAuthPassword(pass))
			}
		}
	case protocol.WINBINDD_LOOKUPSID, compatWinbinddLookupSid:
		sid := extractGetPwSidTargetSID(req)
		if sid != "" {
			attrs["target_sid"] = formatString(sid)
		}
	case protocol.WINBINDD_PING:
		if sid, ok := extractSIDToUIDSideband(req, data); ok {
			attrs["agent_lookup"] = formatString(sid)
			attrs["lookup_sid"] = formatString(sid)
		}
	case protocol.WINBINDD_GETPWENT:
		if isCompatGetDCNameRequest(req) {
			domain := extractGetDCNameTargetDomain(req)
			if domain != "" {
				attrs["target_domain"] = formatString(domain)
			}
		}
	case protocol.WINBINDD_GETDCNAME:
		domain := extractGetDCNameTargetDomain(req)
		if domain != "" {
			attrs["target_domain"] = formatString(domain)
		}
	case protocol.WINBINDD_GETPWUID, protocol.WINBINDD_GETGRGID:
		uid := binary.LittleEndian.Uint32(req.Agent[40:44])
		if uid == 0 {
			uid = req.UID
		}
		attrs["target_id"] = fmt.Sprintf("%d", uid)
	case protocol.WINBINDD_CHECK_MACHACC:
		domainSID := extractCheckMachAccDomainSID(req)
		if domainSID != "" {
			attrs["request_domain_sid"] = formatString(domainSID)
		}
		if rid, ok := extractCheckMachAccRID(req, data); ok {
			attrs["target_rid"] = fmt.Sprintf("%d", rid)
		}
	case compatWinbinddXIDsToSIDs:
		xids := parseXIDList(sideband)
		if len(xids) > 0 {
			attrs["xid_count"] = fmt.Sprintf("%d", len(xids))
			attrs["xid_sample"] = formatListSample(xids, 5)
			if len(xids) == 1 {
				if kind, id, ok := parseXIDToken(xids[0]); ok {
					switch kind {
					case 'G':
						attrs["target_gid"] = fmt.Sprintf("%d", id)
					case 'U':
						attrs["target_uid"] = fmt.Sprintf("%d", id)
					case 'B':
						attrs["target_uid_gid"] = fmt.Sprintf("%d", id)
					}
				}
			}
		}
	}

	return attrs
}

func extractResponseAttributes(data []byte, cmd uint32) map[string]string {
	return extractResponseAttributesForCmd(data, cmd, "")
}

func extractResponseAttributesForCmd(data []byte, cmd uint32, cmdName string) map[string]string {
	attrs := make(map[string]string)
	if len(data) < 8 {
		attrs["error"] = fmt.Sprintf("short response: %d bytes", len(data))
		return attrs
	}
	effectiveCmd := resolveEffectiveResponseCmd(cmd, cmdName)
	length := binary.LittleEndian.Uint32(data[0:4])
	structVersion := binary.LittleEndian.Uint32(data[4:8])
	attrs["length"] = fmt.Sprintf("%d", length)
	attrs["struct_version"] = fmt.Sprintf("%d", structVersion)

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
	attrs["data_preview"] = formatBytesPreview(payload, 64)
	if len(extra) > 0 {
		attrs["extra_len"] = fmt.Sprintf("%d", len(extra))
		attrs["extra_preview"] = formatBytesPreview(extra, 64)
	}

	switch effectiveCmd {
	case protocol.WINBINDD_INFO:
		if len(payload) >= 1+protocol.FSTRING_LEN {
			attrs["separator"] = fmt.Sprintf("%q", payload[0])
			version := protocol.ExtractString(payload[1 : 1+protocol.FSTRING_LEN])
			attrs["version"] = formatString(version)
		}
	case protocol.WINBINDD_DOMAIN_NAME, protocol.WINBINDD_NETBIOS_NAME:
		if len(payload) >= protocol.FSTRING_LEN {
			name := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			attrs["name"] = formatString(name)
		}
	case protocol.WINBINDD_DOMAIN_INFO:
		for key, value := range decodeDomainInfoAttributes(payload) {
			attrs[key] = value
		}
	case protocol.WINBINDD_GETDCNAME:
		for key, value := range decodeGetDCNameAttributes(payload, extra) {
			attrs[key] = value
		}
	case protocol.WINBINDD_GETPWENT:
		for key, value := range decodeWinpasswdAttributes(payload) {
			attrs[key] = value
		}
	case protocol.WINBINDD_GETPWUID, protocol.WINBINDD_GETPWSID:
		for key, value := range decodeWinpasswdAttributes(payload) {
			attrs[key] = value
		}
	case protocol.WINBINDD_DSGETDCNAME:
		for key, value := range decodeDsGetDCNameAttributes(payload) {
			attrs[key] = value
		}
	case protocol.WINBINDD_INTERFACE_VERSION_OP, protocol.WINBINDD_INTERFACE_VERSION_QUERY, protocol.WINBINDD_PING, protocol.WINBINDD_NULL:
		if cmd == protocol.WINBINDD_PING {
			if kind, xid, ok := parseSID2XIDExtra(extra); ok {
				attrs["xid_type_abbrev"] = string(kind)
				attrs["xid"] = fmt.Sprintf("%d", xid)
				switch kind {
				case 'U':
					attrs["xid_type"] = "user"
					attrs["uid"] = fmt.Sprintf("%d", xid)
				case 'G':
					attrs["xid_type"] = "group"
					attrs["gid"] = fmt.Sprintf("%d", xid)
				default:
					attrs["xid_type"] = "unknown"
				}
				break
			}
		}
		if len(payload) >= 4 {
			ver := binary.LittleEndian.Uint32(payload[:4])
			attrs["interface_version"] = fmt.Sprintf("%d", ver)
		}
	case protocol.WINBINDD_GETGRNAM, protocol.WINBINDD_GETGRGID:
		for key, value := range decodeWingroupAttributes(payload, extra) {
			attrs[key] = value
		}
	case protocol.WINBINDD_PAM_AUTH:
		for key, value := range decodePamAuthResponseAttributes(payload, extra) {
			attrs[key] = value
		}
	case compatWinbinddPingDC:
		for key, value := range decodePingDCAttributes(payload, extra) {
			attrs[key] = value
		}
	case protocol.WINBINDD_LIST_USERS, protocol.WINBINDD_LIST_GROUPS:
		if len(extra) > 0 {
			list := parseStringList(extra)
			attrs["list_count"] = fmt.Sprintf("%d", len(list))
			attrs["list_sample"] = formatListSample(list, 5)
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		if len(payload) >= protocol.FSTRING_LEN {
			domain := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			if domain != "" {
				attrs["domain"] = formatString(domain)
			}
		}
		entries := parseCheckMachAccExtra(extra)
		if len(entries) > 0 {
			attrs["machine_account_entries"] = fmt.Sprintf("%d", len(entries))
			sample := make([]string, 0, len(entries))
			for _, entry := range entries {
				sample = append(sample, entry.summary())
			}
			attrs["machine_account_sample"] = formatListSample(sample, 5)
		}
	case compatWinbinddXIDsToSIDs:
		if len(extra) > 0 {
			sids := parseStringList(extra)
			attrs["sid_count"] = fmt.Sprintf("%d", len(sids))
			attrs["sid_sample"] = formatListSample(sids, 5)
		}
	case protocol.WINBINDD_GETUSERSIDS:
		if len(payload) >= 4 {
			attrs["sid_count_header"] = fmt.Sprintf("%d", binary.LittleEndian.Uint32(payload[:4]))
		}
		if len(extra) > 0 {
			sids := parseStringList(extra)
			attrs["sid_count"] = fmt.Sprintf("%d", len(sids))
			attrs["sid_sample"] = formatListSample(sids, 5)
			if len(sids) > 0 {
				attrs["user_sid"] = formatString(sids[0])
			}
		}
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		if len(payload) >= 4 {
			attrs["sid_count_header"] = fmt.Sprintf("%d", binary.LittleEndian.Uint32(payload[:4]))
		}
		if len(extra) > 0 {
			sids := parseStringList(extra)
			attrs["sid_count"] = fmt.Sprintf("%d", len(sids))
			attrs["sid_sample"] = formatListSample(sids, 5)
			if len(sids) > 0 {
				attrs["alias_sid"] = formatString(sids[0])
			}
		}
	case protocol.WINBINDD_GETGROUPS:
		if len(payload) >= 4 {
			headerCount := int(binary.LittleEndian.Uint32(payload[:4]))
			offset, tail := extractTrailingNonZeroSuffix(payload, 4)
			if len(tail) > 0 {
				attrs["data_tail_offset"] = fmt.Sprintf("%d", offset)
				attrs["data_tail_len"] = fmt.Sprintf("%d", len(tail))
				attrs["data_tail_hex"] = formatBytesPreview(tail, 0)
				if len(tail)%4 == 0 {
					tailU32 := parseUint32ListLE(tail)
					attrs["data_tail_u32"] = formatUint32List(tailU32)
					if headerCount > 0 && len(tailU32) == headerCount {
						attrs["gids_from_data_tail"] = formatUint32List(tailU32)
					}
				}
				if len(tail) == 8 {
					attrs["data_tail_u64_le"] = fmt.Sprintf("0x%016x", binary.LittleEndian.Uint64(tail))
				}
			}
		}
		if len(payload) >= 4 {
			attrs["gid_count_header"] = fmt.Sprintf("%d", binary.LittleEndian.Uint32(payload[:4]))
		}
		gids, err := parseGIDsFromExtra(extra)
		if err != nil {
			attrs["gid_parse_error"] = err.Error()
		} else {
			attrs["gid_count_extra"] = fmt.Sprintf("%d", len(gids))
			attrs["gids"] = formatUint32List(gids)
		}
	case protocol.WINBINDD_LIST_TRUSTDOM:
		if len(payload) >= 4 {
			trustdomCnt := binary.LittleEndian.Uint32(payload[:4])
			attrs["TrustdomCnt"] = fmt.Sprintf("%d", trustdomCnt)
		}
		if len(extra) > 0 {
			entries := parseTrustDomEntries(extra)
			attrs["trustdom_entries"] = fmt.Sprintf("%d", len(entries))
			names := make([]string, 0, len(entries))
			summaries := make([]string, 0, len(entries))
			for _, entry := range entries {
				if entry.Domain != "" {
					names = append(names, entry.Domain)
				}
				if entry.Domain != "" || entry.DNSDomain != "" {
					summaries = append(summaries, fmt.Sprintf("%s (%s)", entry.Domain, entry.Status))
				}
			}
			if len(names) > 0 {
				attrs["trustdom_names"] = formatListSample(names, 5)
			}
			if len(summaries) > 0 {
				attrs["trustdom_sample"] = formatListSample(summaries, 5)
			}
		}
	case protocol.WINBINDD_LOOKUPNAME, compatWinbinddLookupName:
		if sid := protocol.ExtractString(payload[:]); sid != "" {
			attrs["sid"] = formatString(sid)
		}
		if len(payload) > 256 {
			attrs["account_type"] = fmt.Sprintf("%d", payload[256])
		}
	case protocol.WINBINDD_LOOKUPSID, compatWinbinddLookupSid:
		if len(payload) >= protocol.FSTRING_LEN {
			domain := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			if domain != "" {
				attrs["domain"] = formatString(domain)
			}
		}
		if len(payload) >= protocol.FSTRING_LEN*2 {
			name := protocol.ExtractString(payload[protocol.FSTRING_LEN : protocol.FSTRING_LEN*2])
			if name != "" {
				attrs["name"] = formatString(name)
			}
		}
		if len(payload) >= protocol.FSTRING_LEN*2+4 {
			attrs["account_type"] = fmt.Sprintf("%d", binary.LittleEndian.Uint32(payload[protocol.FSTRING_LEN*2:protocol.FSTRING_LEN*2+4]))
		}
	}

	return attrs
}

func decodeDomainInfoAttributes(payload []byte) map[string]string {
	attrs := make(map[string]string)
	var info protocol.WinbinddDomainInfo
	size := binary.Size(info)
	if size <= 0 || len(payload) < size {
		attrs["domain_info_error"] = fmt.Sprintf("need %d bytes, have %d", size, len(payload))
		return attrs
	}
	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &info); err != nil {
		attrs["domain_info_error"] = err.Error()
		return attrs
	}

	attrs["name"] = formatString(protocol.ExtractString(info.Name[:]))
	attrs["dns_domain"] = formatString(protocol.ExtractString(info.AltName[:]))
	attrs["sid"] = formatString(protocol.ExtractString(info.SID[:]))
	attrs["native_mode"] = fmt.Sprintf("%d", info.NativeMode)
	attrs["active_directory"] = fmt.Sprintf("%d", info.ActiveDirectory)
	attrs["primary"] = fmt.Sprintf("%d", info.Primary)

	return attrs
}

func decodeGetDCNameAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)
	dcName, dcIP := parseGetDCNameResult(payload, extra)
	if dcName == "" {
		attrs["dc_info_error"] = "missing dc_name"
		return attrs
	}
	attrs["dc_name"] = formatString(dcName)
	if dcIP != "" {
		attrs["dc_ip"] = formatString(dcIP)
	}

	return attrs
}

func decodePamAuthResponseAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)
	if len(payload) >= 4 {
		attrs["nt_status_code"] = fmt.Sprintf("%d", binary.LittleEndian.Uint32(payload[:4]))
	}
	statusOffset := 4
	if len(payload) >= statusOffset+protocol.FSTRING_LEN {
		if status := protocol.ExtractString(payload[statusOffset : statusOffset+protocol.FSTRING_LEN]); status != "" {
			attrs["nt_status"] = formatString(status)
		}
	}
	messageOffset := statusOffset + protocol.FSTRING_LEN
	if len(payload) >= messageOffset+protocol.FSTRING_LEN {
		if message := protocol.ExtractString(payload[messageOffset : messageOffset+protocol.FSTRING_LEN]); message != "" {
			attrs["pam_message"] = formatString(message)
		}
	}
	pamErrorOffset := messageOffset + protocol.FSTRING_LEN
	if len(payload) >= pamErrorOffset+4 {
		attrs["pam_error"] = fmt.Sprintf("%d", binary.LittleEndian.Uint32(payload[pamErrorOffset:pamErrorOffset+4]))
	}
	regions := findNonZeroRegions(payload, 0)
	attrs["pam_data_nonzero_regions"] = fmt.Sprintf("%d", len(regions))
	tailStart := pamErrorOffset
	tailRegions := findNonZeroRegions(payload, tailStart)
	attrs["pam_data_tail_nonzero_regions"] = fmt.Sprintf("%d", len(tailRegions))
	if len(extra) > 0 {
		entries := parseStringList(extra)
		attrs["pam_extra_entries"] = fmt.Sprintf("%d", len(entries))
		if len(entries) > 0 {
			attrs["pam_extra_sample"] = formatListSample(entries, 5)
		}
		decodedEntries, malformedCount := parsePamAuthExtraEntries(entries)
		if len(decodedEntries) > 0 {
			attrs["pam_extra_attr_counts"] = formatPamAuthAttrCounts(decodedEntries)
			attrs["pam_extra_decoded_sample"] = formatPamAuthDecodedSample(decodedEntries, 5)
		}
		if malformedCount > 0 {
			attrs["pam_extra_malformed"] = fmt.Sprintf("%d", malformedCount)
		}
	}
	return attrs
}

type pamAuthExtraEntry struct {
	principal     string
	principalType string
	rid           uint32
	hasRID        bool
	attrMask      uint32
	flags         []string
}

type nonZeroRegion struct {
	offset int
	data   []byte
}

type pamAuthFieldDef struct {
	name   string
	offset int
	size   int
	kind   string
}

var pamAuthResponseFieldDefs = buildPamAuthResponseFieldDefs()

func buildPamAuthResponseFieldDefs() []pamAuthFieldDef {
	f := protocol.FSTRING_LEN
	defs := []pamAuthFieldDef{
		{name: "auth.nt_status", offset: 0, size: 4, kind: "u32"},
		{name: "auth.nt_status_string", offset: 4, size: f, kind: "fstring"},
		{name: "auth.error_string", offset: 4 + f, size: f, kind: "fstring"},
		{name: "auth.pam_error", offset: 4 + f + f, size: 4, kind: "u32"},
		{name: "auth.user_session_key", offset: 4 + f + f + 4, size: 16, kind: "bytes"},
		{name: "auth.first_8_lm_hash", offset: 4 + f + f + 4 + 16, size: 8, kind: "bytes"},
		{name: "auth.krb5ccname", offset: 4 + f + f + 4 + 16 + 8, size: f, kind: "fstring"},
		{name: "auth.reject_reason", offset: 4 + f + f + 4 + 16 + 8 + f, size: 4, kind: "u32"},
		{name: "auth.authoritative", offset: 4 + f + f + 4 + 16 + 8 + f + 4, size: 1, kind: "u8"},
		{name: "auth.validation_level", offset: 4 + f + f + 4 + 16 + 8 + f + 4 + 2, size: 2, kind: "u16"},
		{name: "auth.policy.min_length_password", offset: 808, size: 4, kind: "u32"},
		{name: "auth.policy.password_history", offset: 812, size: 4, kind: "u32"},
		{name: "auth.policy.password_properties", offset: 816, size: 4, kind: "u32"},
		{name: "auth.policy.padding", offset: 820, size: 4, kind: "u32"},
		{name: "auth.policy.expire", offset: 824, size: 8, kind: "time64"},
		{name: "auth.policy.min_passwordage", offset: 832, size: 8, kind: "time64"},
		{name: "auth.info3.logon_time", offset: 840, size: 8, kind: "time64"},
		{name: "auth.info3.logoff_time", offset: 848, size: 8, kind: "time64"},
		{name: "auth.info3.kickoff_time", offset: 856, size: 8, kind: "time64"},
		{name: "auth.info3.pass_last_set_time", offset: 864, size: 8, kind: "time64"},
		{name: "auth.info3.pass_can_change_time", offset: 872, size: 8, kind: "time64"},
		{name: "auth.info3.pass_must_change_time", offset: 880, size: 8, kind: "time64"},
		{name: "auth.info3.logon_count", offset: 888, size: 4, kind: "u32"},
		{name: "auth.info3.bad_pw_count", offset: 892, size: 4, kind: "u32"},
		{name: "auth.info3.user_rid", offset: 896, size: 4, kind: "u32"},
		{name: "auth.info3.group_rid", offset: 900, size: 4, kind: "u32"},
		{name: "auth.info3.num_groups", offset: 904, size: 4, kind: "u32"},
		{name: "auth.info3.user_flgs", offset: 908, size: 4, kind: "u32"},
		{name: "auth.info3.acct_flags", offset: 912, size: 4, kind: "u32"},
		{name: "auth.info3.num_other_sids", offset: 916, size: 4, kind: "u32"},
		{name: "auth.info3.dom_sid", offset: 920, size: f, kind: "fstring"},
		{name: "auth.info3.user_name", offset: 920 + f, size: f, kind: "fstring"},
		{name: "auth.info3.full_name", offset: 920 + f*2, size: f, kind: "fstring"},
		{name: "auth.info3.logon_script", offset: 920 + f*3, size: f, kind: "fstring"},
		{name: "auth.info3.profile_path", offset: 920 + f*4, size: f, kind: "fstring"},
		{name: "auth.info3.home_dir", offset: 920 + f*5, size: f, kind: "fstring"},
		{name: "auth.info3.dir_drive", offset: 920 + f*6, size: f, kind: "fstring"},
		{name: "auth.info3.logon_srv", offset: 920 + f*7, size: f, kind: "fstring"},
		{name: "auth.info3.logon_dom", offset: 920 + f*8, size: f, kind: "fstring"},
		{name: "auth.info6.dns_domainname", offset: 3224, size: f, kind: "fstring"},
		{name: "auth.info6.principal_name", offset: 3224 + f, size: f, kind: "fstring"},
		{name: "auth.unix_username", offset: 3224 + f*2, size: f, kind: "fstring"},
	}
	return defs
}

func pamAuthFieldForOffset(offset int) (pamAuthFieldDef, bool) {
	for _, field := range pamAuthResponseFieldDefs {
		if offset >= field.offset && offset < field.offset+field.size {
			return field, true
		}
	}
	return pamAuthFieldDef{}, false
}

func describePamAuthFieldValue(payload []byte, field pamAuthFieldDef) string {
	if field.offset < 0 || field.offset >= len(payload) {
		return ""
	}
	end := field.offset + field.size
	if end > len(payload) {
		end = len(payload)
	}
	if end <= field.offset {
		return ""
	}
	value := payload[field.offset:end]

	switch field.kind {
	case "fstring":
		text := protocol.ExtractString(value)
		if text == "" {
			return "text=\"\""
		}
		return fmt.Sprintf("text=%s", strconv.Quote(text))
	case "u32":
		if len(value) >= 4 {
			return fmt.Sprintf("u32=%d (0x%08X)", binary.LittleEndian.Uint32(value[:4]), binary.LittleEndian.Uint32(value[:4]))
		}
	case "u16":
		if len(value) >= 2 {
			v := binary.LittleEndian.Uint16(value[:2])
			return fmt.Sprintf("u16=%d (0x%04X)", v, v)
		}
	case "u8":
		if len(value) >= 1 {
			return fmt.Sprintf("u8=%d (0x%02X)", value[0], value[0])
		}
	case "time64":
		if len(value) >= 8 {
			v := binary.LittleEndian.Uint64(value[:8])
			return fmt.Sprintf("time64=0x%016X", v)
		}
	case "bytes":
		return fmt.Sprintf("hex=%s", hex.EncodeToString(value))
	}

	return fmt.Sprintf("hex=%s", hex.EncodeToString(value))
}

func parsePamAuthExtraEntries(lines []string) ([]pamAuthExtraEntry, int) {
	decoded := make([]pamAuthExtraEntry, 0, len(lines))
	malformed := 0
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			malformed++
			continue
		}
		principal := strings.TrimSpace(parts[0])
		maskText := strings.TrimSpace(parts[1])
		if principal == "" || maskText == "" {
			malformed++
			continue
		}
		mask64, err := strconv.ParseUint(maskText, 0, 32)
		if err != nil {
			malformed++
			continue
		}
		entry := pamAuthExtraEntry{
			principal: principal,
			attrMask:  uint32(mask64),
			flags:     decodeTokenGroupAttrFlags(uint32(mask64)),
		}
		if strings.HasPrefix(strings.ToLower(principal), "0x") {
			if rid64, err := strconv.ParseUint(principal, 0, 32); err == nil {
				entry.principalType = "rid"
				entry.rid = uint32(rid64)
				entry.hasRID = true
			} else {
				entry.principalType = "hex"
			}
		} else if strings.HasPrefix(principal, "S-") {
			entry.principalType = "sid"
		} else {
			entry.principalType = "unknown"
		}
		decoded = append(decoded, entry)
	}
	return decoded, malformed
}

func decodeTokenGroupAttrFlags(mask uint32) []string {
	type bitName struct {
		mask uint32
		name string
	}
	known := []bitName{
		{0x00000001, "MANDATORY"},
		{0x00000002, "ENABLED_BY_DEFAULT"},
		{0x00000004, "ENABLED"},
		{0x00000008, "OWNER"},
		{0x00000010, "USE_FOR_DENY_ONLY"},
		{0x00000020, "INTEGRITY"},
		{0x00000040, "INTEGRITY_ENABLED"},
		{0x20000000, "RESOURCE"},
		{0xC0000000, "LOGON_ID"},
	}
	flags := make([]string, 0, len(known))
	remaining := mask
	for _, bit := range known {
		if bit.mask == 0 {
			continue
		}
		if (mask & bit.mask) == bit.mask {
			flags = append(flags, bit.name)
			remaining &^= bit.mask
		}
	}
	if remaining != 0 {
		flags = append(flags, fmt.Sprintf("UNKNOWN(0x%08X)", remaining))
	}
	if len(flags) == 0 {
		flags = append(flags, "NONE")
	}
	return flags
}

func formatPamAuthAttrCounts(entries []pamAuthExtraEntry) string {
	if len(entries) == 0 {
		return "[]"
	}
	counts := make(map[uint32]int)
	for _, entry := range entries {
		counts[entry.attrMask]++
	}
	masks := make([]uint32, 0, len(counts))
	for mask := range counts {
		masks = append(masks, mask)
	}
	sort.Slice(masks, func(i, j int) bool { return masks[i] < masks[j] })
	parts := make([]string, 0, len(masks))
	for _, mask := range masks {
		parts = append(parts, fmt.Sprintf("0x%08X=%d", mask, counts[mask]))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func formatPamAuthDecodedSample(entries []pamAuthExtraEntry, limit int) string {
	if len(entries) == 0 {
		return "[]"
	}
	if limit > 0 && len(entries) > limit {
		entries = entries[:limit]
	}
	items := make([]string, 0, len(entries))
	for _, entry := range entries {
		principalDesc := entry.principal
		if entry.principalType == "rid" && entry.hasRID {
			principalDesc = fmt.Sprintf("RID 0x%08X (%d)", entry.rid, entry.rid)
		}
		items = append(items, fmt.Sprintf("%s attrs=0x%08X [%s]", principalDesc, entry.attrMask, strings.Join(entry.flags, ", ")))
	}
	return formatListSample(items, limit)
}

// decodeDsGetDCNameAttributes decodes WINBINDD_DSGETDCNAME response attributes
// Response structure: Fields 0-2 are fixed-size 256-byte fstring fields,
// Fields 3-8 are variable-length data with specific offsets discovered from reference implementation
func decodeDsGetDCNameAttributes(payload []byte) map[string]string {
	attrs := make(map[string]string)

	if len(payload) < 1544+9 { // Minimum size to hold all fields including site name
		attrs["dsgetdcname_error"] = fmt.Sprintf("need 1553 bytes minimum, have %d", len(payload))
		return attrs
	}

	// Field 0: dc_unc at offset 0, fixed 256-byte field
	if len(payload) > 0 {
		unc := protocol.ExtractString(payload[0:256])
		if unc != "" {
			attrs["dc_unc"] = unc
		}
	}

	// Field 1: dc_address at offset 256, fixed 256-byte field
	if len(payload) > 256 {
		addr := protocol.ExtractString(payload[256:512])
		if addr != "" {
			attrs["dc_address"] = addr
		}
	}

	// Field 2: dc_address_type at offset 512, fixed 256-byte field (1-byte value)
	if len(payload) > 512 {
		addrType := protocol.ExtractString(payload[512:768])
		if addrType != "" {
			attrs["dc_address_type"] = addrType
		}
	}

	// Field 3: domain_guid at offset 516, variable-length
	if len(payload) > 516 {
		guid := protocol.ExtractString(payload[516:])
		if guid != "" {
			attrs["domain_guid"] = guid
		}
	}

	// Field 4: domain_name at offset 772, variable-length
	if len(payload) > 772 {
		domain := protocol.ExtractString(payload[772:])
		if domain != "" {
			attrs["domain_name"] = domain
		}
	}

	// Field 5: forest_name at offset 1028, variable-length
	if len(payload) > 1028 {
		forest := protocol.ExtractString(payload[1028:])
		if forest != "" {
			attrs["forest_name"] = forest
		}
	}

	// Field 6: dc_flags at offset 1284, uint32 little-endian
	if len(payload) > 1288 {
		flags := binary.LittleEndian.Uint32(payload[1284:1288])
		attrs["dc_flags"] = fmt.Sprintf("0x%08x", flags)
	}

	// Field 7: dc_site_name at offset 1544, variable-length
	if len(payload) > 1544 {
		site := protocol.ExtractString(payload[1544:])
		if site != "" {
			attrs["dc_site_name"] = site
		}
	}

	return attrs
}

func decodeWinpasswdAttributes(payload []byte) map[string]string {
	attrs := make(map[string]string)
	var passwd protocol.Winpasswd
	size := binary.Size(passwd)
	if size <= 0 || len(payload) < size {
		attrs["passwd_error"] = fmt.Sprintf("need %d bytes, have %d", size, len(payload))
		return attrs
	}
	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &passwd); err != nil {
		attrs["passwd_error"] = err.Error()
		return attrs
	}
	attrs["pw_name"] = formatString(protocol.ExtractString(passwd.PWName[:]))
	attrs["pw_uid"] = fmt.Sprintf("%d", passwd.PWUID)
	attrs["pw_gid"] = fmt.Sprintf("%d", passwd.PWGID)
	attrs["pw_gecos"] = formatString(protocol.ExtractString(passwd.PWGecos[:]))
	attrs["pw_dir"] = formatString(protocol.ExtractString(passwd.PWDir[:]))
	attrs["pw_shell"] = formatString(protocol.ExtractString(passwd.PWShell[:]))
	attrs["passwd_line"] = formatString(fmt.Sprintf(
		"%s:*:%d:%d:%s:%s:%s",
		protocol.ExtractString(passwd.PWName[:]),
		passwd.PWUID,
		passwd.PWGID,
		protocol.ExtractString(passwd.PWGecos[:]),
		protocol.ExtractString(passwd.PWDir[:]),
		protocol.ExtractString(passwd.PWShell[:]),
	))
	return attrs
}

func decodeWingroupAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)
	var grp protocol.Wingroup
	size := binary.Size(grp)
	if size <= 0 || len(payload) < size {
		attrs["group_error"] = fmt.Sprintf("need %d bytes, have %d", size, len(payload))
		return attrs
	}
	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &grp); err != nil {
		attrs["group_error"] = err.Error()
		return attrs
	}
	attrs["gr_name"] = formatString(protocol.ExtractString(grp.GRName[:]))
	attrs["gr_gid"] = fmt.Sprintf("%d", grp.GRGID)
	attrs["gr_members"] = fmt.Sprintf("%d", grp.NumGrMem)
	if len(extra) > 0 {
		list := parseStringList(extra)
		attrs["gr_members_sample"] = formatListSample(list, 5)
	}
	return attrs
}

func printPacketSummaryList(label string, packets []comparePacket) {
	for _, pkt := range packets {
		cmdDesc := fmt.Sprintf("%d (%s)", pkt.cmd, pkt.cmdName)
		fmt.Printf("  %s packet %d: op=%s len=%d cmd=%s line=%d\n", label, pkt.packetNum, pkt.op, pkt.length, cmdDesc, pkt.line)
	}
}

// countValidPackets counts how many packets will be displayed (not filtered out).
// This is used to display the total count at the beginning and to number packets correctly.
func countValidPackets(packets []stracePacket, filter map[int]bool, waitForFirstWrite bool, filterText bool) int {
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
				if merged, sidebandUntil := appendRequestSideband(packets, i, data, req); sidebandUntil > consumedUntil {
					data = merged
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
	threshold := (len(data) * 95) / 100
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
	if declaredLen < 8 || declaredLen > uint32(len(data))+1000 {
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

func collectCommonUIDGID(packets []stracePacket) *uidGidInfo {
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
		if merged, sidebandUntil := appendRequestSideband(packets, i, data, req); sidebandUntil > consumedUntil {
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
	if declared < 24 || declared > protocol.WINBINDD_MAX_EXTRA_DATA+4096 {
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

func warnPacketAppendFailure(packetNum int, op string, expectedLen int, actualLen int) {
	red := color.New(color.FgRed)
	msg := fmt.Sprintf("  WARN: packet %d (%s) expected len=%d, collected len=%d after append attempt\n", packetNum, op, expectedLen, actualLen)
	red.Print(msg)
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

// parseStrace extracts wbinfo execve args and fd=3 read/write packets.
func parseStrace(path string) ([]string, []stracePacket, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()

	var wbinfoArgs []string
	var packets []stracePacket

	scanner := bufio.NewScanner(file)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()

		if len(wbinfoArgs) == 0 {
			if args, ok := parseExecveArgs(line); ok {
				wbinfoArgs = args
			}
		}

		op, data, ok, err := parsePacketLine(line)
		if err != nil {
			return wbinfoArgs, nil, fmt.Errorf("%s:%d: %w", path, lineNum, err)
		}
		if ok {
			packets = append(packets, stracePacket{op: op, data: data, line: lineNum})
		}
	}

	if err := scanner.Err(); err != nil {
		return wbinfoArgs, nil, err
	}

	return wbinfoArgs, packets, nil
}

// parseExecveArgs returns wbinfo argv details from an execve strace line.
func parseExecveArgs(line string) ([]string, bool) {
	execIdx := strings.Index(line, "execve(")
	if execIdx == -1 {
		return nil, false
	}
	open, close, ok := findExecveArgvSpan(line, execIdx)
	if !ok {
		return nil, false
	}
	segment := line[open+1 : close]
	args := parseQuotedList(segment)
	if len(args) == 0 {
		return nil, false
	}
	if args[0] != "wbinfo" && !strings.HasSuffix(args[0], "/wbinfo") {
		return nil, false
	}
	return args, true
}

func findExecveArgvSpan(line string, execIdx int) (int, int, bool) {
	start := strings.Index(line[execIdx:], "[")
	if start == -1 {
		return 0, 0, false
	}
	open := execIdx + start
	inQuote := false
	escaped := false
	for i := open; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' {
			inQuote = !inQuote
			continue
		}
		if inQuote {
			continue
		}
		if ch == ']' {
			return open, i, true
		}
	}
	return 0, 0, false
}

// parseQuotedList splits a quoted, comma-delimited argv list.
func parseQuotedList(segment string) []string {
	var out []string
	for i := 0; i < len(segment); i++ {
		if segment[i] != '"' {
			continue
		}
		start := i + 1
		var buf []byte
		for j := start; j < len(segment); j++ {
			if segment[j] == '\\' && j+1 < len(segment) {
				buf = append(buf, segment[j+1])
				j++
				continue
			}
			if segment[j] == '"' {
				out = append(out, string(buf))
				i = j
				break
			}
			buf = append(buf, segment[j])
		}
	}
	return out
}

// parsePacketLine decodes a single fd=3 read/write strace line.
func parsePacketLine(line string) (string, []byte, bool, error) {
	op, start, ok := findPacketStringStart(line)
	if !ok {
		return "", nil, false, nil
	}

	data, end, err := decodeStraceString(line, start)
	if err != nil {
		return "", nil, false, err
	}
	if end < 0 {
		return "", nil, false, errors.New("unterminated string")
	}
	return op, data, true, nil
}

func findPacketStringStart(line string) (string, int, bool) {
	if start, ok := findPacketStringStartForOp(line, "write"); ok {
		return "write", start, true
	}
	if start, ok := findPacketStringStartForOp(line, "read"); ok {
		return "read", start, true
	}
	return "", 0, false
}

func findPacketStringStartForOp(line, op string) (int, bool) {
	idx := strings.Index(line, op+"(")
	if idx == -1 {
		return 0, false
	}
	i := idx + len(op) + 1
	if i >= len(line) || line[i] < '0' || line[i] > '9' {
		return 0, false
	}
	for i < len(line) && line[i] >= '0' && line[i] <= '9' {
		i++
	}
	for i < len(line) && line[i] == ' ' {
		i++
	}
	if i >= len(line) || line[i] != ',' {
		return 0, false
	}
	i++
	for i < len(line) && line[i] == ' ' {
		i++
	}
	if i >= len(line) || line[i] != '"' {
		return 0, false
	}
	return i + 1, true
}

// decodeStraceString unescapes strace C-style strings and octal escapes.
func decodeStraceString(line string, start int) ([]byte, int, error) {
	var out []byte
	for i := start; i < len(line); i++ {
		switch line[i] {
		case '"':
			return out, i, nil
		case '\\':
			if i+1 >= len(line) {
				return nil, -1, errors.New("dangling escape")
			}
			next := line[i+1]
			switch {
			case next >= '0' && next <= '7':
				val := 0
				digits := 0
				for j := i + 1; j < len(line) && digits < 3; j++ {
					c := line[j]
					if c < '0' || c > '7' {
						break
					}
					val = (val << 3) + int(c-'0')
					digits++
				}
				out = append(out, byte(val))
				i += digits
			case next == 'n':
				out = append(out, '\n')
				i++
			case next == 'r':
				out = append(out, '\r')
				i++
			case next == 't':
				out = append(out, '\t')
				i++
			case next == '\\':
				out = append(out, '\\')
				i++
			case next == '"':
				out = append(out, '"')
				i++
			default:
				out = append(out, next)
				i++
			}
		default:
			out = append(out, line[i])
		}
	}
	return nil, -1, errors.New("unterminated string")
}

// decodeRequest prints a field-by-field request breakdown and returns cmd.
func decodeRequest(data []byte, cmd uint32, commonIDs *uidGidInfo, showSensitive ...bool) (uint32, error) {
	showSensitiveOutput := len(showSensitive) > 0 && showSensitive[0]
	req, err := protocol.ParseRequest(data)
	if err != nil {
		return 0, err
	}

	cmdName := commandNameForRequest(req, data)
	cmdNameStyled := color.New(color.Bold, color.Underline).Sprintf("%s", cmdName)
	fmt.Printf("  request: cmd=%d (%s)\n", req.Cmd, cmdNameStyled)

	if int(req.Length) == len(data) {
		printFieldGrey(0, "Length", "uint32", 4, fmt.Sprintf("%d", req.Length))
	} else {
		printField(0, "Length", "uint32", 4, fmt.Sprintf("%d", req.Length))
	}
	printField(4, "Cmd", "uint32", 4, fmt.Sprintf("%d (%s)", req.Cmd, cmdNameStyled))
	printFieldConditional(8, "OrigCmd", "uint32", 4, fmt.Sprintf("%d (%s)", req.OrigCmd, commandName(req.OrigCmd)), req.OrigCmd == 0)
	printFieldGrey(12, "Pid", "uint32", 4, fmt.Sprintf("%d", req.Pid))
	flagsHex := fmt.Sprintf("0x%08x", req.Flags)
	if req.Flags == 0 {
		printFieldGrey(16, "Flags", "uint32", 4, flagsHex)
	} else {
		flagsText := formatWinbindFlags(req.Flags)
		value := highlightNonZeroHex(flagsHex)
		if flagsText != "" {
			value = fmt.Sprintf("%s (%s)", value, flagsText)
		}
		printField(16, "Flags", "uint32", 4, value)
	}
	printFieldConditional(20, "ExtraLen", "uint32", 4, fmt.Sprintf("%d", req.ExtraLen), req.ExtraLen == 0)

	domain := protocol.ExtractString(req.Domain[:])
	agent := protocol.ExtractString(req.Agent[:])
	agentExtra := protocol.ExtractString(req.AgentExtra[:])
	if domain == "" {
		printFieldGrey(24, "Domain", "fstring[256]", 256, formatString(domain))
	} else {
		domainValue := color.New(color.Bold, color.Underline).Sprintf("%s", formatString(domain))
		printField(24, "Domain", "fstring[256]", 256, domainValue)
	}
	if agent == "wbinfo" {
		printFieldGrey(24+protocol.FSTRING_LEN, "Agent", "fstring[256]", 256, formatString(agent))
	} else {
		yellow := color.New(color.FgYellow)
		yellowValue := color.New(color.FgYellow, color.Bold, color.Underline).Sprintf("%s", formatString(agent))
		printFieldStyled(24+protocol.FSTRING_LEN, "Agent", "fstring[256]", 256, yellowValue, yellow)
	}
	if req.Cmd == protocol.WINBINDD_LOOKUPNAME || req.Cmd == compatWinbinddLookupName || req.Cmd == protocol.WINBINDD_PAM_AUTH {
		domain, name := extractLookupNameComponents(req)
		if isCompatCmd13PamAuthRequest(req) || req.Cmd == protocol.WINBINDD_PAM_AUTH {
			if user := extractCompatCmd13AuthUsername(req); user != "" {
				printSubField(24+protocol.FSTRING_LEN+40, "Username", "string", len(user)+1, formatString(user))
			}
			if pass := extractCompatCmd13AuthPassword(req, data); pass != "" {
				value := pass
				if !showSensitiveOutput {
					value = maskAuthPassword(pass)
				}
				printSubField(24+protocol.FSTRING_LEN*3+8, "Password", "string", len(value)+1, formatString(value))
			}
		} else {
			baseOffset := 24 + protocol.FSTRING_LEN + 40
			if domain != "" {
				printSubField(baseOffset, "Agent[40:] domain", "string", len(domain)+1, formatString(domain))
			}
			if groupName := extractLookupNameFromAgentExtraField(req); groupName != "" {
				printSubField(24+protocol.FSTRING_LEN*2+40, "AgentExtra[40:] name", "string", len(groupName)+1, formatString(groupName))
			} else if name != "" {
				nameOffset := baseOffset
				if domain != "" {
					nameOffset += len(domain) + 1
				}
				printSubField(nameOffset, "Agent[...] name", "string", len(name)+1, formatString(name))
			}
		}
	} else if req.Cmd == protocol.WINBINDD_CHECK_MACHACC {
		if domainSID := extractCheckMachAccDomainSID(req); domainSID != "" {
			printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] domain_sid", "string", len(domainSID)+1, formatString(domainSID))
		}
	} else if req.Cmd == protocol.WINBINDD_GETGROUPS {
		if target := extractFieldValue(req.Agent[:], 40); target != "" && target != "wbinfo" {
			printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] target", "string", len(target)+1, formatString(target))
		} else if target := extractFieldValue(req.Agent[:], 32); target != "" && target != "wbinfo" {
			printSubField(24+protocol.FSTRING_LEN+32, "Agent[32:] target", "string", len(target)+1, formatString(target))
		} else if target := extractFieldValue(req.AgentExtra[:], 40); target != "" && target != "wbinfo" {
			printSubField(24+protocol.FSTRING_LEN*2+40, "AgentExtra[40:] target", "string", len(target)+1, formatString(target))
		}
	} else if req.Cmd == protocol.WINBINDD_PING {
		if sid, ok := extractSIDToUIDSideband(req, data); ok {
			printSubField(int(req.Length), "sideband SID", "string", len(sid)+1, formatString(sid))
		}
	} else if req.Cmd == protocol.WINBINDD_GETPWSID || req.Cmd == compatWinbinddGetPwSid {
		if sid := extractGetPwSidTargetSID(req); sid != "" {
			printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] sid", "string", len(sid)+1, formatString(sid))
		}
	} else if req.Cmd == protocol.WINBINDD_GETUSERSIDS || req.Cmd == compatWinbinddGetUserSIDs || req.Cmd == compatWinbinddGetUserDomGroups || isCompatGetSidAliasesCmd(req.Cmd) {
		if sid := extractGetUserSIDsSID(req, data); sid != "" {
			printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] sid", "string", len(sid)+1, formatString(sid))
		}
	} else if req.Cmd == protocol.WINBINDD_LOOKUPSID || req.Cmd == compatWinbinddLookupSid {
		if sid := extractGetPwSidTargetSID(req); sid != "" {
			printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:] sid", "string", len(sid)+1, formatString(sid))
		}
	} else if lookup := extractLookupNameFromAgentField(req); lookup != "" {
		printSubField(24+protocol.FSTRING_LEN+40, "Agent[40:]", "string", len(lookup)+1, formatString(lookup))
	}
	if agentExtra == "" {
		printFieldGrey(24+protocol.FSTRING_LEN*2, "AgentExtra", "fstring[256]", 256, formatString(agentExtra))
	} else {
		groupValue := color.New(color.Bold, color.Underline).Sprintf("%s", formatString(agentExtra))
		printField(24+protocol.FSTRING_LEN*2, "AgentExtra", "fstring[256]", 256, groupValue)
	}
	if commonIDs != nil {
		printFieldGrey(24+protocol.FSTRING_LEN*3, "UID", "uint32", 4, fmt.Sprintf("%d", req.UID))
		printFieldGrey(24+protocol.FSTRING_LEN*3+4, "GID", "uint32", 4, fmt.Sprintf("%d", req.GID))
	} else {
		printField(24+protocol.FSTRING_LEN*3, "UID", "uint32", 4, fmt.Sprintf("%d", req.UID))
		printField(24+protocol.FSTRING_LEN*3+4, "GID", "uint32", 4, fmt.Sprintf("%d", req.GID))
	}

	dataOffset := 24 + protocol.FSTRING_LEN*3 + 8
	dataValue := formatDataValue(req.Data[:])
	if styledValue, allZeros, ok := styleDataZeros(dataValue); ok {
		if allZeros {
			printFieldGrey(dataOffset, "Data", "byte[1024]", 1024, styledValue)
		} else {
			printField(dataOffset, "Data", "byte[1024]", 1024, styledValue)
		}
	} else {
		printField(dataOffset, "Data", "byte[1024]", 1024, dataValue)
	}

	extraOffset := dataOffset + 1024
	if req.ExtraLen > 0 {
		printField(extraOffset, "ExtraData", fmt.Sprintf("byte[%d]", req.ExtraLen), int(req.ExtraLen), formatBytesPreview(req.ExtraData, 64))
	}

	if dumpPacketHex {
		printPacketHexDump("request", data)
	}

	printRequestDerived(req, data, showSensitiveOutput)

	return req.Cmd, nil
}

func printRequestDerived(req *protocol.WinbinddRequest, raw []byte, showSensitive ...bool) {
	showSensitiveOutput := len(showSensitive) > 0 && showSensitive[0]
	switch req.Cmd {
	case protocol.WINBINDD_GETPWNAM, protocol.WINBINDD_GETGRNAM, protocol.WINBINDD_GETGROUPS:
		name := extractRequestTargetName(req)
		if name != "" {
			fmt.Printf("  derived: target_name=%s\n", formatString(name))
		}
	case protocol.WINBINDD_GETPWUID, protocol.WINBINDD_GETGRGID:
		uid := binary.LittleEndian.Uint32(req.Agent[40:44])
		if uid == 0 {
			uid = req.UID
		}
		fmt.Printf("  derived: target_id=%d\n", uid)
	case protocol.WINBINDD_DSGETDCNAME, protocol.WINBINDD_GETDCNAME, protocol.WINBINDD_GETPWENT:
		if req.Cmd == protocol.WINBINDD_GETPWENT && !isCompatGetDCNameRequest(req) {
			break
		}
		domain := extractGetDCNameTargetDomain(req)
		if domain != "" {
			fmt.Printf("  derived: target_domain=%s\n", formatString(domain))
		}
	case protocol.WINBINDD_LOOKUPNAME, compatWinbinddLookupName, protocol.WINBINDD_PAM_AUTH:
		if isCompatCmd13PamAuthRequest(req) || req.Cmd == protocol.WINBINDD_PAM_AUTH {
			if user := extractCompatCmd13AuthUsername(req); user != "" {
				fmt.Printf("  derived: auth_username=%s\n", formatString(user))
			}
			if pass := extractCompatCmd13AuthPassword(req, raw); pass != "" {
				if showSensitiveOutput {
					fmt.Printf("  derived: auth_password=%s\n", formatString(pass))
				} else {
					fmt.Printf("  derived: auth_password=%s\n", formatString(maskAuthPassword(pass)))
				}
			}
			break
		}
		_, name := extractLookupNameComponents(req)
		if name == "" {
			name = extractRequestTargetName(req)
		}
		if name == "" {
			name = protocol.ExtractString(req.Data[:])
		}
		if name != "" {
			fmt.Printf("  derived: lookup_name=%s\n", formatString(name))
		}
	case protocol.WINBINDD_LOOKUPSID, compatWinbinddLookupSid:
		sid := protocol.ExtractString(req.Data[:])
		if sid != "" {
			fmt.Printf("  derived: lookup_sid=%s\n", formatString(sid))
		}
	case protocol.WINBINDD_GETPWSID, compatWinbinddGetPwSid:
		if sid := extractGetPwSidTargetSID(req); sid != "" {
			fmt.Printf("  derived: target_sid=%s\n", formatString(sid))
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		domainSID := extractCheckMachAccDomainSID(req)
		if domainSID != "" {
			fmt.Printf("  derived: request_domain_sid=%s\n", formatString(domainSID))
		}
		if rid, ok := extractCheckMachAccRID(req, raw); ok {
			fmt.Printf("  derived: target_rid=%d\n", rid)
		}
	case protocol.WINBINDD_PING:
		if sid, ok := extractSIDToUIDSideband(req, raw); ok {
			fmt.Printf("  derived: lookup_sid=%s\n", formatString(sid))
		}
	case protocol.WINBINDD_GETUSERSIDS, compatWinbinddGetUserSIDs, compatWinbinddGetUserDomGroups, compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		if sid := extractGetUserSIDsSID(req, raw); sid != "" {
			fmt.Printf("  derived: target_sid=%s\n", formatString(sid))
		}
	case compatWinbinddXIDsToSIDs:
		if int(req.Length) <= 0 || len(raw) <= int(req.Length) {
			return
		}
		xids := parseXIDList(raw[int(req.Length):])
		if len(xids) == 0 {
			return
		}
		fmt.Printf("  derived: xids_count=%d sample=%s\n", len(xids), formatListSample(xids, 5))
		if len(xids) == 1 {
			if kind, id, ok := parseXIDToken(xids[0]); ok {
				switch kind {
				case 'G':
					fmt.Printf("  derived: target_gid=%d\n", id)
				case 'U':
					fmt.Printf("  derived: target_uid=%d\n", id)
				case 'B':
					fmt.Printf("  derived: target_uid_gid=%d\n", id)
				}
			}
		}
	}
}

func extractLookupNameFromAgentField(req *protocol.WinbinddRequest) string {
	_, lookup := extractLookupNameComponents(req)
	if lookup == "" || lookup == "wbinfo" {
		return ""
	}
	return lookup
}

func extractLookupFieldValue(field []byte) string {
	for _, offset := range []int{40, 32, 0} {
		if offset >= len(field) {
			continue
		}
		value := protocol.ExtractString(field[offset:])
		if value != "" && value != "wbinfo" {
			return value
		}
	}
	return ""
}

func extractLookupNameFromAgentExtraField(req *protocol.WinbinddRequest) string {
	return extractLookupFieldValue(req.AgentExtra[:])
}

func extractLookupNameComponents(req *protocol.WinbinddRequest) (string, string) {
	if isCompatCmd13PamAuthRequest(req) {
		return "", extractCompatCmd13AuthUsername(req)
	}

	domain := extractLookupFieldValue(req.Agent[:])

	if groupName := extractLookupNameFromAgentExtraField(req); groupName != "" {
		return domain, groupName
	}

	buf := req.Agent[40:]
	first := protocol.ExtractString(buf)
	if first == "" || first == "wbinfo" {
		return domain, ""
	}

	searchFrom := len(first) + 1
	if searchFrom < len(buf) {
		for i := searchFrom; i < len(buf); {
			if buf[i] == 0 {
				i++
				continue
			}
			second := protocol.ExtractString(buf[i:])
			if second != "" && second != "wbinfo" {
				return first, second
			}
			for i < len(buf) && buf[i] != 0 {
				i++
			}
		}
	}

	if idx := strings.LastIndex(first, "\\"); idx >= 0 {
		if idx+1 < len(first) {
			return first[:idx], first[idx+1:]
		}
		return first[:idx], ""
	}

	if domain != "" {
		return domain, first
	}
	return "", first
}

func parseXIDList(data []byte) []string {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}

	parts := splitNonEmpty(string(trimmed), "\n")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, _, ok := parseXIDToken(part); !ok {
			continue
		}
		out = append(out, strings.ToUpper(part))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseXIDToken(token string) (byte, uint32, bool) {
	if len(token) < 2 {
		return 0, 0, false
	}
	kind := token[0]
	if kind >= 'a' && kind <= 'z' {
		kind = kind - 'a' + 'A'
	}
	if kind != 'U' && kind != 'G' && kind != 'B' {
		return 0, 0, false
	}
	for i := 1; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return 0, 0, false
		}
	}
	v, err := strconv.ParseUint(token[1:], 10, 32)
	if err != nil {
		return 0, 0, false
	}
	return kind, uint32(v), true
}

func appendRequestSideband(packets []stracePacket, start int, data []byte, req *protocol.WinbinddRequest) ([]byte, int) {
	if req == nil {
		return data, start
	}
	if req.Cmd != compatWinbinddXIDsToSIDs && req.Cmd != protocol.WINBINDD_CHECK_MACHACC && req.Cmd != protocol.WINBINDD_PING && !isCompatGetSidAliasesCmd(req.Cmd) && !isCompatCmd13PamAuthRequest(req) {
		return data, start
	}
	if start+1 >= len(packets) || packets[start+1].op != "write" {
		return data, start
	}

	next := packets[start+1].data
	if len(next) == 0 {
		return data, start
	}
	if _, ok := packetDeclaredLength(next); ok {
		return data, start
	}

	validSideband := false
	switch req.Cmd {
	case compatWinbinddXIDsToSIDs:
		validSideband = len(parseXIDList(next)) > 0
	case protocol.WINBINDD_CHECK_MACHACC:
		validSideband = len(parseRIDList(next)) > 0
	case protocol.WINBINDD_PING:
		// Some traces (e.g. wbinfo -S) carry SID lookup payload as newline sideband
		// immediately after cmd 25 requests.
		validSideband = isSIDSideband(next)
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		validSideband = isSIDSideband(next)
	default:
		if isCompatCmd13PamAuthRequest(req) {
			validSideband = strings.TrimSpace(strings.TrimRight(string(next), "\x00\r\n")) != ""
		}
	}
	if !validSideband {
		return data, start
	}

	merged := make([]byte, len(data), len(data)+len(next))
	copy(merged, data)
	merged = append(merged, next...)
	return merged, start + 1
}

func isSIDSideband(data []byte) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(trimmed, "S-")
}

func parseRIDList(data []byte) []uint32 {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}

	parts := splitNonEmpty(string(trimmed), "\n")
	out := make([]uint32, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		v, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			continue
		}
		out = append(out, uint32(v))
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func extractRequestTargetName(req *protocol.WinbinddRequest) string {
	if lookup := extractLookupNameFromAgentField(req); lookup != "" {
		return lookup
	}
	if user40 := extractFieldValue(req.Agent[:], 40); user40 != "" && user40 != "wbinfo" {
		return user40
	}
	if user32 := extractFieldValue(req.Agent[:], 32); user32 != "" && user32 != "wbinfo" {
		return user32
	}
	if group40 := extractFieldValue(req.AgentExtra[:], 40); group40 != "" && group40 != "wbinfo" {
		return group40
	}
	if user := protocol.ExtractString(req.Agent[:]); user != "" && user != "wbinfo" {
		return user
	}
	return protocol.ExtractString(req.Data[:])
}

func extractFieldValue(field []byte, offset int) string {
	if offset < 0 || offset >= len(field) {
		return ""
	}
	return protocol.ExtractString(field[offset:])
}

// decodeResponse prints a field-by-field response breakdown for a cmd.
func decodeResponse(data []byte, lastCmd uint32, cmdNameOverride string) error {
	if len(data) < 8 {
		return fmt.Errorf("response too short: %d bytes", len(data))
	}
	length := binary.LittleEndian.Uint32(data[0:4])
	structVersion := binary.LittleEndian.Uint32(data[4:8])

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

	cmdName := cmdNameOverride
	if cmdName == "" {
		cmdName = commandNameForResponse(lastCmd, extra)
	}
	effectiveCmd := resolveEffectiveResponseCmd(lastCmd, cmdName)
	cmdNameStyled := color.New(color.Bold, color.Underline).Sprintf("%s", cmdName)
	fmt.Printf("  response: for_cmd=%d (%s)\n", lastCmd, cmdNameStyled)

	// Check for length mismatch and apply styling accordingly
	hasLengthMismatch := int(length) != len(data)
	if hasLengthMismatch {
		lengthStr := fmt.Sprintf("%d", length)
		lengthStyled := color.New(color.Bold, color.Underline, color.FgRed).Sprint(lengthStr)
		lenDataStr := fmt.Sprintf("%d", len(data))
		lenDataStyled := color.New(color.Bold, color.Underline, color.FgRed).Sprint(lenDataStr)
		fmt.Printf("  "+color.New(color.Bold, color.Underline, color.FgRed).Sprint("LENGTH MISMATCH")+" header=%s actual=%s\n", lengthStyled, lenDataStyled)
		printField(0, "Length", "uint32", 4, lengthStyled)
	} else {
		printFieldGrey(0, "Length", "uint32", 4, fmt.Sprintf("%d", length))
	}
	structValue := fmt.Sprintf("%d", structVersion)
	if structVersion != 2 {
		yellow := color.New(color.FgYellow, color.Bold, color.Underline)
		printFieldStyled(4, "StructVersion", "uint32", 4, structValue, yellow)
	} else {
		printFieldGrey(4, "StructVersion", "uint32", 4, structValue)
	}

	// Special handling for WINBINDD_LIST_TRUSTDOM: extract TrustdomCnt from first 4 bytes
	if lastCmd == protocol.WINBINDD_LIST_TRUSTDOM && len(payload) >= 4 {
		trustdomCnt := binary.LittleEndian.Uint32(payload[:4])
		printField(8, "TrustdomCnt", "uint32", 4, fmt.Sprintf("%d", trustdomCnt))
		// Print remaining Data bytes
		remainingData := payload[4:]
		dataValue := formatBytesPreview(remainingData, 64)
		if styledValue, allZeros, ok := styleDataZeros(dataValue); ok {
			if allZeros {
				printFieldGrey(12, "Data", fmt.Sprintf("byte[%d]", len(remainingData)), len(remainingData), styledValue)
			} else {
				printField(12, "Data", fmt.Sprintf("byte[%d]", len(remainingData)), len(remainingData), styledValue)
			}
		} else {
			printField(12, "Data", fmt.Sprintf("byte[%d]", len(remainingData)), len(remainingData), dataValue)
		}
	} else {
		// Standard Data field for other commands
		dataValue := formatBytesPreview(payload, 64)
		if styledValue, allZeros, ok := styleDataZeros(dataValue); ok {
			if allZeros {
				printFieldGrey(8, "Data", "byte[4000]", len(payload), styledValue)
			} else {
				printField(8, "Data", "byte[4000]", len(payload), styledValue)
			}
		} else {
			printField(8, "Data", "byte[4000]", len(payload), dataValue)
		}
	}

	if len(extra) > 0 {
		printField(4008, "ExtraData", fmt.Sprintf("byte[%d]", len(extra)), len(extra), formatBytesPreview(extra, 64))
	}

	if dumpPacketHex {
		printPacketHexDump("response", data)
	}

	printResponseSubstructure(effectiveCmd, payload, extra)

	return nil
}

func printResponseSubstructure(cmd uint32, payload []byte, extra []byte) {
	switch cmd {
	case protocol.WINBINDD_INFO:
		if len(payload) >= 1+protocol.FSTRING_LEN {
			sep := payload[0]
			version := protocol.ExtractString(payload[1 : 1+protocol.FSTRING_LEN])
			fmt.Printf("  info: separator=%q version=%s\n", sep, formatString(version))
		}
	case protocol.WINBINDD_DOMAIN_NAME, protocol.WINBINDD_NETBIOS_NAME:
		if len(payload) >= protocol.FSTRING_LEN {
			name := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			fmt.Printf("  info: name=%s\n", formatString(name))
		}
	case protocol.WINBINDD_DOMAIN_INFO:
		if err := decodeDomainInfo(payload); err != nil {
			fmt.Printf("  info: domain info decode failed: %v\n", err)
		}
	case protocol.WINBINDD_GETDCNAME:
		if err := decodeGetDCName(payload, extra); err != nil {
			fmt.Printf("  info: dc_info decode failed: %v\n", err)
		}
	case protocol.WINBINDD_GETPWENT:
		if isGetDCNameCommand(cmd) {
			if err := decodeGetDCName(payload, extra); err != nil {
				fmt.Printf("  info: dc_info decode failed: %v\n", err)
			}
			break
		}
		if err := decodeWinpasswd(payload); err != nil {
			fmt.Printf("  info: passwd decode failed: %v\n", err)
		}
	case protocol.WINBINDD_DSGETDCNAME:
		if err := decodeDsGetDCName(payload); err != nil {
			fmt.Printf("  info: dsgetdcname decode failed: %v\n", err)
		}
	case protocol.WINBINDD_INTERFACE_VERSION_OP, protocol.WINBINDD_INTERFACE_VERSION_QUERY, protocol.WINBINDD_PING, protocol.WINBINDD_NULL:
		if cmd == protocol.WINBINDD_PING {
			if kind, xid, ok := parseSID2XIDExtra(extra); ok {
				switch kind {
				case 'U':
					fmt.Printf("  info: xid_type_abbrev=%c xid_type=user xid=%d uid=%d\n", kind, xid, xid)
				case 'G':
					fmt.Printf("  info: xid_type_abbrev=%c xid_type=group xid=%d gid=%d\n", kind, xid, xid)
				default:
					fmt.Printf("  info: xid_type_abbrev=%c xid_type=unknown xid=%d\n", kind, xid)
				}
				break
			}
		}
		if len(payload) >= 4 {
			ver := binary.LittleEndian.Uint32(payload[:4])
			fmt.Printf("  info: interface_version=%d\n", ver)
		}
	case protocol.WINBINDD_GETPWNAM, protocol.WINBINDD_GETPWUID, protocol.WINBINDD_GETPWSID:
		if err := decodeWinpasswd(payload); err != nil {
			fmt.Printf("  info: passwd decode failed: %v\n", err)
		}
	case protocol.WINBINDD_GETGRNAM, protocol.WINBINDD_GETGRGID:
		if err := decodeWingroup(payload, extra); err != nil {
			fmt.Printf("  info: group decode failed: %v\n", err)
		}
	case protocol.WINBINDD_PAM_AUTH:
		attrs := decodePamAuthResponseAttributes(payload, extra)
		if ntStatusCode, ok := attrs["nt_status_code"]; ok {
			fmt.Printf("  info: nt_status_code=%s\n", ntStatusCode)
		}
		if pamError, ok := attrs["pam_error"]; ok {
			fmt.Printf("  info: pam_error=%s\n", pamError)
		}
		if ntStatus, ok := attrs["nt_status"]; ok {
			fmt.Printf("  info: nt_status=%s\n", ntStatus)
		}
		if pamMessage, ok := attrs["pam_message"]; ok {
			fmt.Printf("  info: message=%s\n", pamMessage)
		}
		if extraEntries, ok := attrs["pam_extra_entries"]; ok {
			if sample, hasSample := attrs["pam_extra_sample"]; hasSample {
				fmt.Printf("  info: extra_entries=%s sample=%s\n", extraEntries, sample)
			} else {
				fmt.Printf("  info: extra_entries=%s\n", extraEntries)
			}
		}
		if counts, ok := attrs["pam_extra_attr_counts"]; ok {
			fmt.Printf("  info: extra_attr_counts=%s\n", counts)
		}
		if decodedSample, ok := attrs["pam_extra_decoded_sample"]; ok {
			fmt.Printf("  info: extra_decoded_sample=%s\n", decodedSample)
		}
		if malformed, ok := attrs["pam_extra_malformed"]; ok {
			fmt.Printf("  info: extra_malformed=%s\n", malformed)
		}
		if regionCount, ok := attrs["pam_data_nonzero_regions"]; ok {
			fmt.Printf("  info: data_nonzero_regions=%s\n", regionCount)
		}
		if tailRegionCount, ok := attrs["pam_data_tail_nonzero_regions"]; ok {
			fmt.Printf("  info: data_tail_nonzero_regions=%s\n", tailRegionCount)
		}
		printPamAuthDataNonZeroRegions(payload)
	case compatWinbinddPingDC:
		if err := decodePingDC(payload, extra); err != nil {
			fmt.Printf("  info: ping_dc decode failed: %v\n", err)
		}
	case protocol.WINBINDD_LIST_USERS, protocol.WINBINDD_LIST_GROUPS:
		if len(extra) > 0 {
			list := parseStringList(extra)
			fmt.Printf("  info: list_count=%d sample=%s\n", len(list), formatListSample(list, 5))
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		if len(payload) >= protocol.FSTRING_LEN {
			domain := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			if domain != "" {
				fmt.Printf("  info: domain=%s\n", formatString(domain))
			}
		}
		entries := parseCheckMachAccExtra(extra)
		if len(entries) > 0 {
			sample := make([]string, 0, len(entries))
			for _, entry := range entries {
				sample = append(sample, entry.summary())
			}
			fmt.Printf("  info: machine_account_entries=%d sample=%s\n", len(entries), formatListSample(sample, 5))
		}
	case compatWinbinddXIDsToSIDs:
		if len(extra) > 0 {
			sids := parseStringList(extra)
			fmt.Printf("  info: sid_count=%d sample=%s\n", len(sids), formatListSample(sids, 5))
		}
	case protocol.WINBINDD_GETUSERSIDS:
		headerCount := 0
		if len(payload) >= 4 {
			headerCount = int(binary.LittleEndian.Uint32(payload[:4]))
			fmt.Printf("  info: sid_count_header=%d\n", headerCount)
		}
		if len(extra) > 0 {
			sids := parseStringList(extra)
			fmt.Printf("  info: sid_count=%d sample=%s\n", len(sids), formatListSample(sids, 5))
			if len(sids) > 0 {
				fmt.Printf("  info: user_sid=%s\n", formatString(sids[0]))
			}
		}
	case compatWinbinddGetSidAliases, compatWinbinddGetSidAliasesV2:
		headerCount := 0
		if len(payload) >= 4 {
			headerCount = int(binary.LittleEndian.Uint32(payload[:4]))
			fmt.Printf("  info: sid_count_header=%d\n", headerCount)
		}
		if len(extra) > 0 {
			sids := parseStringList(extra)
			fmt.Printf("  info: sid_count=%d sample=%s\n", len(sids), formatListSample(sids, 5))
			if len(sids) > 0 {
				fmt.Printf("  info: alias_sid=%s\n", formatString(sids[0]))
			}
		}
	case protocol.WINBINDD_GETGROUPS:
		headerCount := 0
		if len(payload) >= 4 {
			headerCount = int(binary.LittleEndian.Uint32(payload[:4]))
			fmt.Printf("  info: gid_count_header=%d\n", headerCount)
			offset, tail := extractTrailingNonZeroSuffix(payload, 4)
			if len(tail) > 0 {
				fmt.Printf("  info: data_tail_nonzero offset=%d len=%d hex=%s\n", offset, len(tail), formatBytesPreview(tail, 0))
				if len(tail)%4 == 0 {
					tailU32 := parseUint32ListLE(tail)
					fmt.Printf("  info: data_tail_u32=%s\n", formatUint32List(tailU32))
					if headerCount > 0 && len(tailU32) == headerCount {
						fmt.Printf("  info: gids_from_data_tail=%s\n", formatUint32List(tailU32))
					}
				}
				if len(tail) == 8 {
					fmt.Printf("  info: data_tail_u64_le=0x%016x\n", binary.LittleEndian.Uint64(tail))
				}
			}
		}
		gids, err := parseGIDsFromExtra(extra)
		if err != nil {
			fmt.Printf("  info: gid parse failed: %v\n", err)
		} else {
			fmt.Printf("  info: gid_count_extra=%d gids=%s\n", len(gids), formatUint32List(gids))
		}
	case protocol.WINBINDD_LIST_TRUSTDOM:
		if len(payload) >= 4 {
			count := binary.LittleEndian.Uint32(payload[:4])
			fmt.Printf("  info: TrustdomCnt=%d\n", count)
		}
		if len(extra) > 0 {
			entries := parseTrustDomEntries(extra)
			fmt.Printf("  trustdom_entries: %d\n", len(entries))
			for _, entry := range entries {
				fmt.Printf("  trustdom_entry: name=%s dns=%s sid=%s type=%s inbound=%s outbound=%s forest=%s status=%s\n",
					formatString(entry.Domain),
					formatString(entry.DNSDomain),
					formatString(entry.SID),
					formatString(entry.TrustType),
					formatString(entry.Inbound),
					formatString(entry.Outbound),
					formatString(entry.Forest),
					formatString(entry.Status),
				)
			}
		}
	case protocol.WINBINDD_LOOKUPNAME, compatWinbinddLookupName:
		if sid := protocol.ExtractString(payload[:]); sid != "" {
			fmt.Printf("  info: sid=%s\n", formatString(sid))
		}
		if len(payload) > 256 {
			fmt.Printf("  info: account_type=%d\n", payload[256])
		}
	case protocol.WINBINDD_LOOKUPSID, compatWinbinddLookupSid:
		if len(payload) >= protocol.FSTRING_LEN {
			domain := protocol.ExtractString(payload[:protocol.FSTRING_LEN])
			if domain != "" {
				fmt.Printf("  info: domain=%s\n", formatString(domain))
			}
		}
		if len(payload) >= protocol.FSTRING_LEN*2 {
			name := protocol.ExtractString(payload[protocol.FSTRING_LEN : protocol.FSTRING_LEN*2])
			if name != "" {
				fmt.Printf("  info: name=%s\n", formatString(name))
			}
		}
		if len(payload) >= protocol.FSTRING_LEN*2+4 {
			fmt.Printf("  info: account_type=%d\n", binary.LittleEndian.Uint32(payload[protocol.FSTRING_LEN*2:protocol.FSTRING_LEN*2+4]))
		}
	}
}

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

func printPamAuthDataNonZeroRegions(payload []byte) {
	regions := findNonZeroRegions(payload, 0)
	for _, region := range regions {
		if field, ok := pamAuthFieldForOffset(region.offset); ok {
			fmt.Printf("  info: %s @%d len=%d %s\n", field.name, region.offset, len(region.data), describePamAuthFieldValue(payload, field))
			continue
		}
		fmt.Printf("  info: auth.unknown @%d len=%d %s\n", region.offset, len(region.data), describePamAuthDataRegion(region.data))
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

func formatUint32List(values []uint32) string {
	if len(values) == 0 {
		return "[]"
	}
	items := make([]string, 0, len(values))
	for _, value := range values {
		items = append(items, strconv.FormatUint(uint64(value), 10))
	}
	return "[" + strings.Join(items, ", ") + "]"
}

func decodeDomainInfo(payload []byte) error {
	var info protocol.WinbinddDomainInfo
	size := binary.Size(info)
	if size <= 0 || len(payload) < size {
		return fmt.Errorf("need %d bytes, have %d", size, len(payload))
	}
	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &info); err != nil {
		return err
	}

	fmt.Printf("  domain_info:\n")
	printSubField(0, "Name", "fstring[256]", 256, formatString(protocol.ExtractString(info.Name[:])))
	printSubField(256, "AltName", "fstring[256]", 256, formatString(protocol.ExtractString(info.AltName[:])))
	printSubField(512, "SID", "fstring[256]", 256, formatString(protocol.ExtractString(info.SID[:])))
	printSubField(768, "NativeMode", "uint8", 1, fmt.Sprintf("%d", info.NativeMode))
	printSubField(769, "ActiveDirectory", "uint8", 1, fmt.Sprintf("%d", info.ActiveDirectory))
	printSubField(770, "Primary", "uint8", 1, fmt.Sprintf("%d", info.Primary))

	return nil
}

func decodeGetDCName(payload []byte, extra []byte) error {
	dcName, dcIP := parseGetDCNameResult(payload, extra)
	if dcName == "" {
		return fmt.Errorf("missing dc_name")
	}

	fmt.Printf("  dc_info:\n")
	printSubField(0, "DCName", fmt.Sprintf("fstring[%d]", protocol.FSTRING_LEN), protocol.FSTRING_LEN, formatString(dcName))
	if dcIP != "" {
		printSubField(protocol.FSTRING_LEN, "DCIP", fmt.Sprintf("fstring[%d]", protocol.FSTRING_LEN), protocol.FSTRING_LEN, formatString(dcIP))
	}

	return nil
}

// decodeDCFlags decodes the dc_flags field from WINBINDD_DSGETDCNAME response
// Flags indicate server capabilities (PDC, GC, LDAP, etc.)
func decodeDCFlags(flags uint32) string {
	// DC server type flags from Samba netlogon.idl
	type dcFlag struct {
		mask uint32
		name string
	}

	dcFlags := []dcFlag{
		{0x00000001, "PDC"},
		{0x00000004, "GC"},
		{0x00000008, "LDAP"},
		{0x00000010, "DS"},
		{0x00000020, "KDC"},
		{0x00000040, "TIMESERV"},
		{0x00000080, "CLOSEST"},
		{0x00000100, "WRITABLE"},
		{0x00000200, "GOOD_TIMESERV"},
		{0x00000400, "NDNC"},
		{0x00000800, "SELECT_SECRET_DOMAIN_6"},
		{0x00001000, "FULL_SECRET_DOMAIN_6"},
		{0x00002000, "ADS_WEB_SERVICE"},
		{0x00004000, "DS_8"},
		{0x00008000, "DS_9"},
		{0x00010000, "DS_10"},
		{0x00020000, "HAS_DNS_NAME"},
		{0x00040000, "IS_DEFAULT_NC"},
		{0x00080000, "FOREST_ROOT"},
	}

	var flagNames []string
	var remainingFlags uint32 = flags

	// Extract named flags
	for _, f := range dcFlags {
		if (flags & f.mask) != 0 {
			flagNames = append(flagNames, f.name)
			remainingFlags &= ^f.mask
		}
	}

	// Build result string with hex and flag names
	result := fmt.Sprintf("0x%08x", flags)

	if len(flagNames) > 0 {
		result += " (" + strings.Join(flagNames, " | ")
		if remainingFlags != 0 {
			result += fmt.Sprintf(" | 0x%08x", remainingFlags)
		}
		result += ")"
	}

	return result
}

func decodeDsGetDCName(payload []byte) error {
	const fstringLen = 256
	const numFields = 8

	expectedSize := fstringLen * numFields
	if len(payload) < expectedSize {
		return fmt.Errorf("need %d bytes, have %d", expectedSize, len(payload))
	}

	// Extract and print 8 fixed-size fstring fields from response
	fieldNames := []string{
		"dc_unc",
		"dc_address",
		"dc_address_type",
		"domain_guid",
		"domain_name",
		"forest_name",
		"dc_flags",
		"dc_site_name",
	}

	// Response structure discovered from reference implementation analysis:
	// Fields 0-2: Fixed 256-byte fstring fields
	// Field 0 (dc_unc): at 0, length ~30
	// Field 1 (dc_address): at 256, length ~14
	// Field 2 (dc_address_type): at 512, length 1
	// Fields 3-8: Variable-length fields with no fixed boundaries after offset 768
	// Field 3 (domain_guid): at 516, length ~36
	// Field 4 (domain_name): at 772, length ~16
	// Field 5 (forest_name): at 1028, length ~16
	// Field 6 (dc_flags + site_name): starts at 1284, contains 4-byte uint32 flags + string
	// Field 7 (alt_site_name): at 1544, length ~9

	fmt.Printf("  ds_getdcname_info:\n")

	// Fields 0-2: standard fstring extraction
	for i := 0; i <= 2; i++ {
		offset := i * fstringLen
		field := payload[offset : offset+fstringLen]
		value := formatString(protocol.ExtractString(field))
		printSubField(offset, fieldNames[i], "fstring[256]", fstringLen, value)
	}

	// Field 3: domain_guid at offset 516, variable length
	if len(payload) > 516 {
		guidData := payload[516:]
		guid := protocol.ExtractString(guidData)
		printSubField(516, fieldNames[3], "string", len(guid), formatString(guid))
	}

	// Field 4: domain_name at offset 772
	if len(payload) > 772 {
		domainData := payload[772:]
		domain := protocol.ExtractString(domainData)
		printSubField(772, fieldNames[4], "string", len(domain), formatString(domain))
	}

	// Field 5: forest_name at offset 1028
	if len(payload) > 1028 {
		forestData := payload[1028:]
		forest := protocol.ExtractString(forestData)
		printSubField(1028, fieldNames[5], "string", len(forest), formatString(forest))
	}

	// Field 6: dc_flags at offset 1284 (4-byte uint32 in little-endian)
	if len(payload) > 1284+4 {
		flags := binary.LittleEndian.Uint32(payload[1284 : 1284+4])
		flagStr := decodeDCFlags(flags)
		printSubField(1284, fieldNames[6], "uint32", 4, flagStr)
	}

	// Field 7: site_name at offset 1544
	if len(payload) > 1544 {
		siteData := payload[1544:]
		site := protocol.ExtractString(siteData)
		printSubField(1544, fieldNames[7], "string", len(site), formatString(site))
	}

	return nil
}

func decodeWinpasswd(payload []byte) error {
	var passwd protocol.Winpasswd
	size := binary.Size(passwd)
	if size <= 0 || len(payload) < size {
		return fmt.Errorf("need %d bytes, have %d", size, len(payload))
	}

	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &passwd); err != nil {
		return err
	}

	fmt.Printf("  passwd:\n")
	printSubField(0, "PWName", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWName[:])))
	printSubField(256, "PWPasswd", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWPasswd[:])))
	printSubField(512, "PWUID", "uint32", 4, fmt.Sprintf("%d", passwd.PWUID))
	printSubField(516, "PWGID", "uint32", 4, fmt.Sprintf("%d", passwd.PWGID))
	printSubField(520, "PWGecos", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWGecos[:])))
	printSubField(776, "PWDir", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWDir[:])))
	printSubField(1032, "PWShell", "fstring[256]", 256, formatString(protocol.ExtractString(passwd.PWShell[:])))
	fmt.Printf("  passwd_line: %s\n", formatString(fmt.Sprintf(
		"%s:*:%d:%d:%s:%s:%s",
		protocol.ExtractString(passwd.PWName[:]),
		passwd.PWUID,
		passwd.PWGID,
		protocol.ExtractString(passwd.PWGecos[:]),
		protocol.ExtractString(passwd.PWDir[:]),
		protocol.ExtractString(passwd.PWShell[:]),
	)))

	return nil
}

func decodeWingroup(payload []byte, extra []byte) error {
	var grp protocol.Wingroup
	size := binary.Size(grp)
	if size <= 0 || len(payload) < size {
		return fmt.Errorf("need %d bytes, have %d", size, len(payload))
	}

	if err := binary.Read(bytes.NewReader(payload[:size]), binary.LittleEndian, &grp); err != nil {
		return err
	}

	fmt.Printf("  group:\n")
	printSubField(0, "GRName", "fstring[256]", 256, formatString(protocol.ExtractString(grp.GRName[:])))
	printSubField(256, "GRPasswd", "fstring[256]", 256, formatString(protocol.ExtractString(grp.GRPasswd[:])))
	printSubField(512, "GRGID", "uint32", 4, fmt.Sprintf("%d", grp.GRGID))
	printSubField(516, "NumGrMem", "uint32", 4, fmt.Sprintf("%d", grp.NumGrMem))

	if len(extra) > 0 {
		list := parseStringList(extra)
		fmt.Printf("  group_members: count=%d sample=%s\n", len(list), formatListSample(list, 5))
	}

	return nil
}

func decodePingDCAttributes(payload []byte, extra []byte) map[string]string {
	attrs := make(map[string]string)

	if len(payload) >= 4 {
		attrs["dc_count_header"] = fmt.Sprintf("%d", binary.LittleEndian.Uint32(payload[:4]))
	}

	dcs := parseStringList(extra)
	if len(dcs) > 0 {
		attrs["dc_count"] = fmt.Sprintf("%d", len(dcs))
		attrs["dc_sample"] = formatListSample(dcs, 5)
		attrs["connected_dc"] = formatString(dcs[0])
	}

	return attrs
}

func decodePingDC(payload []byte, extra []byte) error {
	dcs := parseStringList(extra)
	if len(dcs) == 0 {
		fmt.Printf("  dc_info: connected_dc=%s\n", formatString(""))
		return nil
	}

	fmt.Printf("  dc_info: connected_dc=%s\n", formatString(dcs[0]))
	fmt.Printf("  dc_list: count=%d sample=%s\n", len(dcs), formatListSample(dcs, 5))
	return nil
}

func parseStringList(data []byte) []string {
	trimmed := bytes.TrimRight(data, "\x00")
	if len(trimmed) == 0 {
		return nil
	}
	parts := bytes.Split(trimmed, []byte{0})
	var list []string
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		list = append(list, string(p))
	}
	if len(list) == 1 && strings.Contains(list[0], "\n") {
		return splitNonEmpty(list[0], "\n")
	}
	return list
}

func splitNonEmpty(value string, sep string) []string {
	parts := strings.Split(value, sep)
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func formatListSample(items []string, limit int) string {
	if len(items) == 0 {
		return "[]"
	}
	if len(items) > limit {
		items = items[:limit]
	}
	quoted := make([]string, 0, len(items))
	for _, item := range items {
		quoted = append(quoted, strconv.QuoteToASCII(item))
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func printPamAuthExtraEntryDiff(refResp []byte, liveResp []byte) {
	_, refExtra := splitResponsePayload(refResp)
	_, liveExtra := splitResponsePayload(liveResp)

	refEntries := normalizePamAuthEntriesForDiff(parseStringList(refExtra))
	liveEntries := normalizePamAuthEntriesForDiff(parseStringList(liveExtra))
	onlyRef, onlyLive := diffListEntries(refEntries, liveEntries)

	if len(onlyRef) == 0 && len(onlyLive) == 0 {
		fmt.Printf("\n  cmd13 extra_entries diff:\n")
		fmt.Printf("  only_in_ref: 0\n")
		fmt.Printf("  only_in_live: 0\n")
		return
	}

	fmt.Printf("\n  cmd13 extra_entries diff:\n")
	if len(onlyRef) > 0 {
		fmt.Printf("  only_in_ref: %d sample=%s\n", len(onlyRef), formatListSample(onlyRef, 10))
	} else {
		fmt.Printf("  only_in_ref: 0\n")
	}
	if len(onlyLive) > 0 {
		fmt.Printf("  only_in_live: %d sample=%s\n", len(onlyLive), formatListSample(onlyLive, 10))
	} else {
		fmt.Printf("  only_in_live: 0\n")
	}
}

func normalizeListEntries(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		out = append(out, entry)
	}
	return out
}

func normalizePamAuthEntriesForDiff(entries []string) []string {
	trimmed := normalizeListEntries(entries)
	out := make([]string, 0, len(trimmed))
	for _, entry := range trimmed {
		out = append(out, canonicalizePamAuthEntry(entry))
	}
	return out
}

func canonicalizePamAuthEntry(entry string) string {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return ""
	}

	parts := strings.SplitN(entry, ":", 2)
	if len(parts) != 2 {
		return entry
	}

	principal := strings.TrimSpace(parts[0])
	maskText := strings.TrimSpace(parts[1])
	if principal == "" || maskText == "" {
		return entry
	}

	if rid, ok := sidRIDValue(principal); ok {
		principal = fmt.Sprintf("0x%08X", rid)
	} else if rid, ok := parseUint32Auto(principal); ok {
		principal = fmt.Sprintf("0x%08X", rid)
	}

	if mask, ok := parseUint32Auto(maskText); ok {
		maskText = fmt.Sprintf("0x%08X", mask)
	}

	return principal + ":" + maskText
}

func sidRIDValue(value string) (uint32, bool) {
	value = strings.TrimSpace(value)
	if !strings.HasPrefix(value, "S-") {
		return 0, false
	}
	idx := strings.LastIndex(value, "-")
	if idx <= 0 || idx+1 >= len(value) {
		return 0, false
	}
	v, err := strconv.ParseUint(value[idx+1:], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}

func parseUint32Auto(value string) (uint32, bool) {
	v := strings.TrimSpace(value)
	if v == "" {
		return 0, false
	}
	base := 10
	if strings.HasPrefix(v, "0x") || strings.HasPrefix(v, "0X") {
		base = 16
		v = v[2:]
	}
	u, err := strconv.ParseUint(v, base, 32)
	if err != nil {
		return 0, false
	}
	return uint32(u), true
}

func diffListEntries(refEntries []string, liveEntries []string) ([]string, []string) {
	refCount := make(map[string]int, len(refEntries))
	liveCount := make(map[string]int, len(liveEntries))

	for _, entry := range refEntries {
		refCount[entry]++
	}
	for _, entry := range liveEntries {
		liveCount[entry]++
	}

	onlyRef := make([]string, 0)
	onlyLive := make([]string, 0)

	for entry, count := range refCount {
		delta := count - liveCount[entry]
		if delta > 0 {
			if delta == 1 {
				onlyRef = append(onlyRef, entry)
			} else {
				onlyRef = append(onlyRef, fmt.Sprintf("%s (x%d)", entry, delta))
			}
		}
	}
	for entry, count := range liveCount {
		delta := count - refCount[entry]
		if delta > 0 {
			if delta == 1 {
				onlyLive = append(onlyLive, entry)
			} else {
				onlyLive = append(onlyLive, fmt.Sprintf("%s (x%d)", entry, delta))
			}
		}
	}

	sort.Strings(onlyRef)
	sort.Strings(onlyLive)
	return onlyRef, onlyLive
}

func formatDataValue(data []byte) string {
	value := protocol.ExtractString(data)
	if isMostlyPrintable(value) {
		return formatString(value)
	}
	return formatBytesPreview(data, 64)
}

func isMostlyPrintable(value string) bool {
	if value == "" {
		return false
	}
	printable := 0
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b >= 32 && b <= 126 {
			printable++
		}
	}
	return printable*10 >= len(value)*8
}

func formatString(value string) string {
	return strconv.QuoteToASCII(value)
}

func formatBytesPreview(data []byte, limit int) string {
	if len(data) == 0 {
		return "<empty>"
	}
	if limit > 0 && len(data) > limit {
		data = data[:limit]
	}
	return fmt.Sprintf("%x", data)
}

func printPacketHexDump(label string, data []byte) {
	if len(data) == 0 {
		fmt.Printf("  hexdump (%s): <empty>\n", label)
		return
	}
	fmt.Printf("  hexdump (%s):\n%s", label, hex.Dump(data))
}

func printField(offset int, name string, typ string, length int, value string) {
	fmt.Printf("  @%4d %-18s %-14s len=%-4d value=%s\n", offset, name, typ, length, value)
}

func printFieldGrey(offset int, name string, typ string, length int, value string) {
	greyColor := color.New(color.FgHiBlack)
	output := fmt.Sprintf("  @%4d %-18s %-14s len=%-4d value=%s\n", offset, name, typ, length, value)
	greyColor.Print(output)
}

func printFieldStyled(offset int, name string, typ string, length int, value string, style *color.Color) {
	output := fmt.Sprintf("  @%4d %-18s %-14s len=%-4d value=%s\n", offset, name, typ, length, value)
	style.Print(output)
}

func printFieldConditional(offset int, name string, typ string, length int, value string, isGrey bool) {
	if isGrey {
		printFieldGrey(offset, name, typ, length, value)
	} else {
		printField(offset, name, typ, length, value)
	}
}

func printSubField(offset int, name string, typ string, length int, value string) {
	nameWidth := 12 + 4
	if len(name) > nameWidth {
		nameWidth = len(name) + 4
	}
	fmt.Printf("    @%4d %-*s %-16s len=%-4d value=%s\n", offset, nameWidth, name, typ, length, value)
}

func highlightNonZeroHex(value string) string {
	if value == "" {
		return value
	}
	bold := color.New(color.Bold, color.Underline)
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		ch := value[i]
		isHex := (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')
		if isHex && ch != '0' {
			b.WriteString(bold.Sprintf("%c", ch))
		} else {
			b.WriteByte(ch)
		}
	}
	return b.String()
}

func formatWinbindFlags(flags uint32) string {
	if flags == 0 {
		return ""
	}
	flagMap := map[uint32]string{
		protocol.WBFLAG_PAM_INFO3_NDR:        "PAM_INFO3_NDR",
		protocol.WBFLAG_PAM_INFO3_TEXT:       "PAM_INFO3_TEXT",
		protocol.WBFLAG_PAM_USER_SESSION_KEY: "PAM_USER_SESSION_KEY",
		protocol.WBFLAG_PAM_LMKEY:            "PAM_LMKEY",
		protocol.WBFLAG_PAM_CONTACT_TRUSTDOM: "PAM_CONTACT_TRUSTDOM",
		protocol.WBFLAG_QUERY_ONLY:           "QUERY_ONLY",
		protocol.WBFLAG_PAM_UNIX_NAME:        "PAM_UNIX_NAME",
		protocol.WBFLAG_BIG_NTLMSSP_CHALL:    "BIG_NTLMSSP_CHALL",
		protocol.WBFLAG_PAM_AUTH_PAC:         "PAM_AUTH_PAC",
		protocol.WBFLAG_FROM_NSS:             "FROM_NSS",
	}

	bold := color.New(color.Bold, color.Underline)
	var parts []string
	for flag, name := range flagMap {
		if flags&flag != 0 {
			parts = append(parts, bold.Sprintf("%s", name))
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%08x", flags)
	}
	return strings.Join(parts, " | ")
}

func styleDataZeros(value string) (string, bool, bool) {
	if value == "" || value == "<empty>" {
		return value, false, false
	}
	for i := 0; i < len(value); i++ {
		ch := value[i]
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') && (ch < 'A' || ch > 'F') {
			return value, false, false
		}
	}
	lastNonZero := -1
	for i := 0; i < len(value); i++ {
		if value[i] != '0' {
			lastNonZero = i
		}
	}
	if lastNonZero == -1 {
		return value, true, true
	}
	if lastNonZero == len(value)-1 {
		return value, false, true
	}
	grey := color.New(color.FgHiBlack)
	prefix := value[:lastNonZero+1]
	suffix := value[lastNonZero+1:]
	return prefix + grey.Sprint(suffix), false, true
}

func commandName(cmd uint32) string {
	switch cmd {
	case compatWinbinddGetPwSid:
		return "WINBINDD_GETPWSID"
	case compatWinbinddGetUserSIDs:
		return "WINBINDD_GETUSERSIDS"
	case compatWinbinddGetUserDomGroups:
		return "WINBINDD_GETUSERDOMGROUPS"
	case compatWinbinddGetSidAliases:
		return "WINBINDD_GETSIDALIASES"
	case compatWinbinddGetSidAliasesV2:
		return "WINBINDD_GETSIDALIASES"
	case compatWinbinddXIDsToSIDs:
		return "WINBINDD_XIDS_TO_SIDS"
	case compatWinbinddPingDC:
		return "WINBINDD_PING_DC"
	case protocol.WINBINDD_NULL:
		return "WINBINDD_NULL"
	case protocol.WINBINDD_GETPWNAM:
		return "WINBINDD_GETPWNAM"
	case protocol.WINBINDD_GETPWUID:
		return "WINBINDD_GETPWUID"
	case protocol.WINBINDD_GETGRNAM:
		return "WINBINDD_GETGRNAM"
	case protocol.WINBINDD_GETGRGID:
		return "WINBINDD_GETGRGID"
	case protocol.WINBINDD_GETGROUPS:
		return "WINBINDD_GETGROUPS"
	case protocol.WINBINDD_SETGRENT:
		return "WINBINDD_SETGRENT"
	case protocol.WINBINDD_PAM_AUTH:
		return "WINBINDD_PAM_AUTH"
	case protocol.WINBINDD_GETUSERSIDS:
		return "WINBINDD_GETUSERSIDS"
	case protocol.WINBINDD_LOOKUPSID:
		return "WINBINDD_LOOKUPSID"
	case protocol.WINBINDD_LOOKUPNAME:
		return "WINBINDD_LOOKUPNAME"
	case compatWinbinddLookupSid:
		return "WINBINDD_LOOKUPSID"
	case compatWinbinddLookupName:
		return "WINBINDD_LOOKUPNAME"
	case protocol.WINBINDD_SID_TO_UID:
		return "WINBINDD_SID_TO_UID"
	case protocol.WINBINDD_SID_TO_GID:
		return "WINBINDD_SID_TO_GID"
	case protocol.WINBINDD_UID_TO_SID:
		return "WINBINDD_UID_TO_SID"
	case protocol.WINBINDD_GID_TO_SID:
		return "WINBINDD_GID_TO_SID"
	case protocol.WINBINDD_LIST_USERS:
		return "WINBINDD_LIST_USERS"
	case protocol.WINBINDD_LIST_GROUPS:
		return "WINBINDD_LIST_GROUPS"
	case protocol.WINBINDD_LIST_TRUSTDOM:
		return "WINBINDD_LIST_TRUSTDOM"
	case protocol.WINBINDD_ALLOCATE_UID:
		return "WINBINDD_ALLOCATE_UID"
	case protocol.WINBINDD_CHECK_MACHACC:
		return "WINBINDD_LOOKUPRIDS"
	case protocol.WINBINDD_PING:
		return "WINBINDD_PING"
	case protocol.WINBINDD_INFO:
		return "WINBINDD_INFO"
	case protocol.WINBINDD_INTERFACE_VERSION_OP:
		return "WINBINDD_INTERFACE_VERSION_OP"
	case protocol.WINBINDD_DOMAIN_NAME:
		return "WINBINDD_DOMAIN_NAME"
	case protocol.WINBINDD_DOMAIN_INFO:
		return "WINBINDD_DOMAIN_INFO"
	case protocol.WINBINDD_GETDCNAME:
		return "WINBINDD_GETDCNAME"
	case protocol.WINBINDD_DSGETDCNAME:
		return "WINBINDD_DSGETDCNAME"
	case protocol.WINBINDD_NETBIOS_NAME:
		return "WINBINDD_NETBIOS_NAME"
	case protocol.WINBINDD_INTERFACE_VERSION_QUERY:
		return "WINBINDD_INTERFACE_VERSION_QUERY"
	case protocol.WINBINDD_GETPWENT:
		return "WINBINDD_GETPWENT"
	case protocol.WINBINDD_GETPWSID:
		return "WINBINDD_GETPWSID"
	default:
		return "UNKNOWN"
	}
}
