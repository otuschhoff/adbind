//go:build !windows

package server

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// Legacy clients can omit sidebands, so optional probing must not consume the request budget.
const (
	sidebandProbeTimeout = 5 * time.Millisecond
	maxSidebandBytes     = 4096
)

func readXIDsToSIDsSideband(appLogger *logging.Logger, conn net.Conn, reader *bufio.Reader) []byte {
	return readRequestSideband(appLogger, conn, reader, protocol.WinbindCmdUnixIDsToSIDs)
}

func readLookupRIDSSideband(appLogger *logging.Logger, conn net.Conn, reader *bufio.Reader) []byte {
	return readRequestSideband(appLogger, conn, reader, protocol.WinbindCmdCheckMachineAccount)
}

const compatWinbinddGetSidAliasesCmd uint32 = 46

const compatWinbinddGetSidAliasesCmdV2 uint32 = 47

func readRequestSideband(appLogger *logging.Logger, conn net.Conn, reader *bufio.Reader, cmd uint32) []byte {
	if conn == nil || reader == nil {
		return nil
	}
	var hasPrefix func(byte) bool
	var valid func([]byte) bool
	switch cmd {
	case protocol.WinbindCmdUnixIDsToSIDs:
		hasPrefix, valid = isXIDPrefix, isValidXIDsToSIDsSideband
	case protocol.WinbindCmdCheckMachineAccount:
		hasPrefix, valid = isRIDPrefix, isValidLookupRIDSSideband
	case protocol.WinbindCmdPing, compatWinbinddGetSidAliasesCmd, compatWinbinddGetSidAliasesCmdV2:
		hasPrefix, valid = isSIDPrefix, isValidSIDToUIDSideband
	default:
		return nil
	}

	if err := conn.SetReadDeadline(time.Now().Add(sidebandProbeTimeout)); err != nil {
		return nil
	}
	defer func() {
		if err := conn.SetReadDeadline(time.Time{}); err != nil {
			appLogger.Debugf("Error clearing winbind sideband read deadline: %v", err)
		}
	}()

	first, err := reader.Peek(1)
	if err != nil || len(first) == 0 || !hasPrefix(first[0]) {
		return nil
	}

	sideband := make([]byte, 0, 64)
	for len(sideband) < maxSidebandBytes {
		b, readErr := reader.ReadByte()
		if readErr != nil {
			return nil
		}
		sideband = append(sideband, b)
		if b != 0 {
			continue
		}
		if valid(sideband) {
			return sideband
		}
		return nil
	}
	return nil
}

func isSIDPrefix(b byte) bool {
	return b == 'S'
}

func isValidSIDToUIDSideband(data []byte) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if trimmed == "" {
		return false
	}
	return strings.HasPrefix(trimmed, "S-")
}

func sidToUIDSideband(data []byte) string {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if strings.HasPrefix(trimmed, "S-") {
		return trimmed
	}
	return ""
}

func isXIDPrefix(b byte) bool {
	switch b {
	case 'U', 'u', 'G', 'g', 'B', 'b':
		return true
	default:
		return false
	}
}

func isRIDPrefix(b byte) bool {
	return b >= '0' && b <= '9'
}

func isValidXIDsToSIDsSideband(data []byte) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if trimmed == "" {
		return false
	}

	for _, token := range strings.Split(trimmed, "\n") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if _, ok := parseSocketXIDToken(token); !ok {
			return false
		}
	}
	return true
}

func isValidLookupRIDSSideband(data []byte) bool {
	trimmed := strings.TrimSpace(strings.TrimRight(string(data), "\x00"))
	if trimmed == "" {
		return false
	}

	tokens := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == '\n' || r == ',' || r == ' ' || r == '\t' || r == '\r'
	})
	if len(tokens) == 0 {
		return false
	}

	for _, token := range tokens {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		if _, err := strconv.ParseUint(token, 10, 32); err != nil {
			return false
		}
	}
	return true
}

func parseSocketXIDToken(token string) (uint32, bool) {
	if len(token) < 2 {
		return 0, false
	}
	if !isXIDPrefix(token[0]) {
		return 0, false
	}
	for i := 1; i < len(token); i++ {
		if token[i] < '0' || token[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(token[1:], 10, 32)
	if err != nil {
		return 0, false
	}
	return uint32(v), true
}
