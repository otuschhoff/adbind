package stracedecode

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

// Budget four text bytes per octal-escaped frame byte, including the decoder's
// legacy fixed-frame allowance, plus room for strace's syscall metadata.
const (
	traceLineMetadataBytes = 256
	maxTraceLineBytes      = 4*(protocol.WinbindMaxExtraData+traceFrameAllowanceBytes) + traceLineMetadataBytes
	initialDecodeBufCap    = 256
	maxOctalEscapeDigits   = 3
)

var errNonRegularCapture = errors.New("capture must be a regular file")

// parseStrace extracts wbinfo execve args and fd=3 read/write packets.
func parseStrace(ctx context.Context, path string) (_ []string, _ []stracePacket, err error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, fmt.Errorf("load trace %s: %w", path, ctxErr)
	}
	file, err := openCapture(path)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if closeErr := file.Close(); closeErr != nil {
			err = errors.Join(err, fmt.Errorf("close capture: %w", closeErr))
		}
	}()

	info, err := file.Stat()
	if err != nil {
		return nil, nil, fmt.Errorf("inspect opened capture: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, nil, &os.PathError{Op: "load trace", Path: path, Err: errNonRegularCapture}
	}

	return scanStrace(ctx, path, file)
}

func scanStrace(ctx context.Context, path string, input io.Reader) ([]string, []stracePacket, error) {
	var wbinfoArgs []string
	var packets []stracePacket

	scanner := newTraceScanner(ctx, input)
	lineNum := 0
	for ctx.Err() == nil && scanner.Scan() {
		lineNum++
		line := scanner.Text()

		if len(wbinfoArgs) == 0 {
			if args, ok := parseExecveArgs(line); ok {
				wbinfoArgs = args
			}
		}

		op, data, ok, err := parsePacketLine(line)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, fmt.Errorf("%s:%d: load trace: %w", path, lineNum, ctxErr)
		}
		if err != nil {
			return wbinfoArgs, nil, fmt.Errorf("%s:%d: %w", path, lineNum, err)
		}
		if ok {
			packets = append(packets, stracePacket{op: op, data: data, line: lineNum})
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("%s:%d: load trace: %w", path, lineNum+1, err)
	}
	if err := scanner.Err(); err != nil {
		return wbinfoArgs, nil, traceScanError(path, lineNum+1, err)
	}

	return wbinfoArgs, packets, nil
}

func traceScanError(path string, lineNum int, err error) error {
	if errors.Is(err, bufio.ErrTooLong) {
		return fmt.Errorf("%s:%d: strace line exceeds %d bytes: %w", path, lineNum, maxTraceLineBytes, err)
	}
	return fmt.Errorf("%s:%d: read strace: %w", path, lineNum, err)
}

func newTraceScanner(ctx context.Context, input io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(nil, maxTraceLineBytes+len("\r\n"))
	scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
		// Check buffered lines and partial lines, not just file reads.
		if err := ctx.Err(); err != nil {
			return 0, nil, fmt.Errorf("scan trace line: %w", err)
		}
		// Scanner also sets atEOF on read failures. Only a real EOF can
		// complete an unterminated line.
		return scanTraceLine(data, atEOF && scanner.Err() == nil)
	})
	return scanner
}

func scanTraceLine(data []byte, atEOF bool) (int, []byte, error) {
	advance, line, _ := bufio.ScanLines(data, atEOF) // ScanLines never returns an error.
	lineBytes := len(line)
	if advance > 0 && data[advance-1] != '\n' {
		// ScanLines strips a bare final CR; it is not a CRLF delimiter.
		lineBytes = advance
	}
	if lineBytes > maxTraceLineBytes {
		return 0, nil, bufio.ErrTooLong
	}
	return advance, line, nil
}

// parseExecveArgs returns wbinfo argv details from an execve strace line.
func parseExecveArgs(line string) ([]string, bool) {
	execIdx := strings.Index(line, "execve(")
	if execIdx == -1 {
		return nil, false
	}
	open, end, ok := findExecveArgvSpan(line, execIdx)
	if !ok {
		return nil, false
	}
	segment := line[open+1 : end]
	args := parseQuotedList(segment)
	if len(args) == 0 {
		return nil, false
	}
	if args[0] != agentWBInfo && !strings.HasSuffix(args[0], "/wbinfo") {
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
	if start, ok := findPacketStringStartForOp(line, dirWrite); ok {
		return dirWrite, start, true
	}
	if start, ok := findPacketStringStartForOp(line, dirRead); ok {
		return dirRead, start, true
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
	out := make([]byte, 0, min(len(line)-start, initialDecodeBufCap))
	for i := start; i < len(line); i++ {
		switch line[i] {
		case '"':
			return out, i, nil
		case '\\':
			if i+1 >= len(line) {
				return nil, -1, errors.New("dangling escape")
			}
			value, consumed := decodeStraceEscape(line[i+1:])
			out = append(out, value)
			i += consumed
		default:
			out = append(out, line[i])
		}
	}
	return nil, -1, errors.New("unterminated string")
}

func decodeStraceEscape(text string) (byte, int) {
	switch text[0] {
	case 'n':
		return '\n', 1
	case 'r':
		return '\r', 1
	case 't':
		return '\t', 1
	case '0', '1', '2', '3', '4', '5', '6', '7':
		var value byte
		limit := min(len(text), maxOctalEscapeDigits)
		for i := range limit {
			digit := text[i]
			if digit < '0' || digit > '7' {
				return value, i
			}
			// Preserve the low byte even for three-digit escapes above 0377.
			value = value<<3 | (digit - '0')
		}
		return value, limit
	default:
		return text[0], 1
	}
}
