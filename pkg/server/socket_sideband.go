//go:build !windows

package server

import (
	"bufio"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

// Legacy clients can omit sidebands, so optional probing must not consume the request budget.
const (
	sidebandProbeTimeout = 5 * time.Millisecond
	maxSidebandBytes     = 4096
)

func readXIDsToSIDsSideband(conn net.Conn, reader *bufio.Reader) []byte {
	return readRequestSideband(conn, reader, protocol.WINBINDD_XIDS_TO_SIDS)
}

func readLookupRIDSSideband(conn net.Conn, reader *bufio.Reader) []byte {
	return readRequestSideband(conn, reader, protocol.WINBINDD_CHECK_MACHACC)
}

const compatWinbinddGetSidAliasesCmd uint32 = 46

const compatWinbinddGetSidAliasesCmdV2 uint32 = 47

func readRequestSideband(conn net.Conn, reader *bufio.Reader, cmd uint32) []byte {
	if conn == nil || reader == nil {
		return nil
	}
	if cmd != protocol.WINBINDD_XIDS_TO_SIDS && cmd != protocol.WINBINDD_CHECK_MACHACC && cmd != protocol.WINBINDD_PING && cmd != compatWinbinddGetSidAliasesCmd && cmd != compatWinbinddGetSidAliasesCmdV2 {
		return nil
	}

	if err := conn.SetReadDeadline(time.Now().Add(sidebandProbeTimeout)); err != nil {
		return nil
	}
	defer conn.SetReadDeadline(time.Time{})

	first, err := reader.Peek(1)
	if err != nil || len(first) == 0 {
		return nil
	}
	switch cmd {
	case protocol.WINBINDD_XIDS_TO_SIDS:
		if !isXIDPrefix(first[0]) {
			return nil
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		if !isRIDPrefix(first[0]) {
			return nil
		}
	case protocol.WINBINDD_PING:
		if first[0] != 'S' {
			return nil
		}
	case compatWinbinddGetSidAliasesCmd, compatWinbinddGetSidAliasesCmdV2:
		if first[0] != 'S' {
			return nil
		}
	}

	sideband := make([]byte, 0, 64)
	for len(sideband) < maxSidebandBytes {
		b, readErr := reader.ReadByte()
		if readErr != nil {
			return nil
		}
		sideband = append(sideband, b)
		if b == 0 {
			break
		}
	}

	if len(sideband) == 0 || sideband[len(sideband)-1] != 0 {
		return nil
	}
	switch cmd {
	case protocol.WINBINDD_XIDS_TO_SIDS:
		if !isValidXIDsToSIDsSideband(sideband) {
			return nil
		}
	case protocol.WINBINDD_CHECK_MACHACC:
		if !isValidLookupRIDSSideband(sideband) {
			return nil
		}
	case protocol.WINBINDD_PING:
		if !isValidSIDToUIDSideband(sideband) {
			return nil
		}
	case compatWinbinddGetSidAliasesCmd, compatWinbinddGetSidAliasesCmdV2:
		if !isValidSIDToUIDSideband(sideband) {
			return nil
		}
	}
	return sideband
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
