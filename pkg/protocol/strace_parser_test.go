package protocol

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/testutil"
)

const fixedRequestLen = 24 + (FSTRING_LEN * 3) + 8 + 1024

func TestParseAllStraceWrites(t *testing.T) {
	for command := uint32(0); command <= 100; command++ {
		t.Run(fmt.Sprintf("command-%d", command), func(t *testing.T) {
			extra := []byte("S-1-5-21-5-7-6-1001\n\x00")
			frame := make([]byte, fixedRequestLen+len(extra))
			binary.LittleEndian.PutUint32(frame[:4], fixtureUint32(t, len(frame)))
			binary.LittleEndian.PutUint32(frame[4:8], command)
			binary.LittleEndian.PutUint32(frame[20:24], fixtureUint32(t, len(extra)))
			copy(frame[fixedRequestLen:], extra)
			path := testutil.WriteSyntheticStrace(t,
				testutil.TraceIO{Operation: "write", Data: frame[:2]},
				testutil.TraceIO{Operation: "write", Data: frame[2:fixedRequestLen]},
				testutil.TraceIO{Operation: "write", Data: frame[fixedRequestLen:]},
				testutil.TraceIO{Operation: "write", Data: frame})
			packets, err := loadStraceWrites(path)
			if err != nil {
				t.Fatalf("failed to load writes from %s: %v", path, err)
			}
			if len(packets) != 2 {
				t.Fatalf("reassembled %d frames, want 2", len(packets))
			}

			for _, pkt := range packets {
				req, err := ParseRequest(pkt.data)
				if err != nil {
					t.Fatalf("ParseRequest failed at line %d: %v", pkt.line, err)
				}

				if req.Length != fixtureUint32(t, len(pkt.data)) {
					t.Fatalf("request length mismatch at line %d: header %d bytes, buffer %d bytes", pkt.line, req.Length, len(pkt.data))
				}
				if req.Cmd != command || !bytes.Equal(req.ExtraData, extra) {
					t.Fatalf("command/sideband lost: command=%d extra=%q", req.Cmd, req.ExtraData)
				}
				if len(pkt.data) < fixedRequestLen {
					t.Fatalf("request too short at line %d: got %d, want at least %d", pkt.line, len(pkt.data), fixedRequestLen)
				}

				extraLen := int(req.ExtraLen)
				expectedExtra := len(pkt.data) - fixedRequestLen
				if extraLen != 0 && extraLen != expectedExtra {
					t.Fatalf("extra length mismatch at line %d: header %d bytes, expected %d bytes", pkt.line, extraLen, expectedExtra)
				}
				if extraLen > 0 && extraLen != len(req.ExtraData) {
					t.Fatalf("extra data size mismatch at line %d: parsed %d bytes, expected %d bytes", pkt.line, len(req.ExtraData), extraLen)
				}
			}
		})
	}
}

func TestLoadStraceWritesRejectsTruncatedFrames(t *testing.T) {
	for _, data := range [][]byte{{1, 2}, {24, 0, 0, 0}, {255, 255, 255, 255}} {
		path := testutil.WriteSyntheticStrace(t, testutil.TraceIO{Operation: "write", Data: data})
		if _, err := loadStraceWrites(path); err == nil {
			t.Fatalf("accepted malformed frame %v", data)
		}
	}
}

type stracePacket struct {
	data []byte
	line int
}

func listStraceFiles(root string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if filepath.Base(path) == "winbind-reference.strace" {
			files = append(files, path)
		}
		return nil
	})
	return files, err
}

func loadStraceWrites(path string) ([]stracePacket, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var packets []stracePacket
	var pending []byte
	firstLine := 0
	scanner := bufio.NewScanner(file)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		data, ok, err := parseStraceWrite(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNum, err)
		}
		if !ok {
			continue
		}
		if len(pending) == 0 {
			firstLine = lineNum
		}
		pending = append(pending, data...)
		for len(pending) >= 4 {
			length := int(binary.LittleEndian.Uint32(pending[:4]))
			if length < fixedRequestLen || length > 1<<20 {
				return nil, fmt.Errorf("line %d: invalid frame length %d", firstLine, length)
			}
			if len(pending) < length {
				break
			}
			packets = append(packets, stracePacket{data: append([]byte(nil), pending[:length]...), line: firstLine})
			pending = pending[length:]
			firstLine = lineNum
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(pending) != 0 {
		return nil, fmt.Errorf("line %d: truncated frame (%d bytes)", firstLine, len(pending))
	}
	return packets, nil
}

func parseStraceWrite(line string) ([]byte, bool, error) {
	const writePrefix = "write(3, \""
	idx := strings.Index(line, writePrefix)
	if idx == -1 {
		return nil, false, nil
	}

	start := idx + len(writePrefix)
	data, end, err := decodeStraceString(line, start)
	if err != nil {
		return nil, false, err
	}
	if end < 0 {
		return nil, false, errors.New("unterminated string")
	}
	return data, true, nil
}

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

func findProjectRoot() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(wd, "go.mod")); err == nil {
			return wd, nil
		}
		parent := filepath.Dir(wd)
		if parent == wd {
			return "", errors.New("project root not found")
		}
		wd = parent
	}
}
