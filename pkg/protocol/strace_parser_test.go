package protocol

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixedRequestLen = 24 + (FSTRING_LEN * 3) + 8 + 1024

func TestParseAllStraceWrites(t *testing.T) {
	rootDir, err := findProjectRoot()
	if err != nil {
		t.Fatalf("failed to locate project root: %v", err)
	}

	straceRoot := filepath.Join(rootDir, "test", "strace")
	files, err := listStraceFiles(straceRoot)
	if err != nil {
		t.Fatalf("failed to list strace files: %v", err)
	}
	if len(files) == 0 {
		t.Fatalf("no winbind-reference.strace files found under %s", straceRoot)
	}

	for _, path := range files {
		path := path
		t.Run(filepath.Base(filepath.Dir(path)), func(t *testing.T) {
			packets, err := loadStraceWrites(path)
			if err != nil {
				t.Fatalf("failed to load writes from %s: %v", path, err)
			}
			if len(packets) == 0 {
				t.Fatalf("no write packets found in %s", path)
			}

			for _, pkt := range packets {
				req, err := ParseRequest(pkt.data)
				if err != nil {
					t.Fatalf("ParseRequest failed at line %d: %v", pkt.line, err)
				}

				if req.Length != uint32(len(pkt.data)) {
					t.Fatalf("request length mismatch at line %d: header %d bytes, buffer %d bytes", pkt.line, req.Length, len(pkt.data))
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
		packets = append(packets, stracePacket{data: data, line: lineNum})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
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
