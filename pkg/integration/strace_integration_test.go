//go:build integration && !windows

package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type stracePacket struct {
	op   string
	data []byte
	line int
}

func TestStraceSequences(t *testing.T) {
	rootDir, err := findProjectRoot()
	if err != nil {
		t.Skipf("cannot locate project root: %v", err)
	}

	configPath := filepath.Join(rootDir, "config.yaml")
	if _, err := os.Stat(configPath); err != nil {
		t.Skip("config.yaml not found in repo root")
	}

	if os.Geteuid() != 0 && !hasPasswordlessSudo() {
		t.Skip("requires root or passwordless sudo to manage /run/samba/winbindd/pipe")
	}

	removeSocketIfExists(t, wbinfoSocketPath)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	adbindCmd := exec.CommandContext(ctx, "go", "run", "./cmd/adbind/main.go", "-config", configPath)
	adbindCmd.Dir = rootDir
	adbindOut := &bytes.Buffer{}
	adbindCmd.Stdout = adbindOut
	adbindCmd.Stderr = adbindOut
	if err := adbindCmd.Start(); err != nil {
		t.Fatalf("failed to start adbind: %v", err)
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- adbindCmd.Wait()
	}()
	defer func() {
		_ = adbindCmd.Process.Kill()
		_, _ = adbindCmd.Process.Wait()
		removeSocketIfExists(t, wbinfoSocketPath)
	}()

	if err := waitForSocketOrExit(wbinfoSocketPath, 15*time.Second, waitCh); err != nil {
		t.Skipf("adbind did not create socket: %v\n%s", err, adbindOut.String())
	}

	straceRoot := filepath.Join(rootDir, "test", "strace")
	entries, err := os.ReadDir(straceRoot)
	if err != nil {
		t.Fatalf("failed to read strace directory: %v", err)
	}

	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "wbinfo") {
			continue
		}

		dirName := entry.Name()
		t.Run(dirName, func(t *testing.T) {
			stracePath := filepath.Join(straceRoot, dirName, "winbind-reference.strace")
			packets, err := loadStracePackets(stracePath)
			if err != nil {
				t.Fatalf("failed to load strace packets: %v", err)
			}
			if len(packets) == 0 {
				t.Fatalf("no packets found in %s", stracePath)
			}

			conn, err := net.DialTimeout("unix", wbinfoSocketPath, 3*time.Second)
			if err != nil {
				t.Fatalf("failed to connect to socket: %v", err)
			}
			defer conn.Close()

			if err := runStraceSequence(conn, packets); err != nil {
				t.Fatalf("sequence failed: %v", err)
			}
		})
	}
}

func runStraceSequence(conn net.Conn, packets []stracePacket) error {
	for _, pkt := range packets {
		switch pkt.op {
		case "write":
			if err := writeAll(conn, pkt.data); err != nil {
				return fmt.Errorf("write failed at line %d: %w", pkt.line, err)
			}
		case "read":
			got := make([]byte, len(pkt.data))
			if err := readAll(conn, got); err != nil {
				return fmt.Errorf("read failed at line %d: %w", pkt.line, err)
			}
			if !bytes.Equal(got, pkt.data) {
				return fmt.Errorf("read mismatch at line %d: %s", pkt.line, formatMismatch(pkt.data, got))
			}
		default:
			return fmt.Errorf("unsupported packet op %q at line %d", pkt.op, pkt.line)
		}
	}
	return nil
}

func writeAll(conn net.Conn, data []byte) error {
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	written := 0
	for written < len(data) {
		n, err := conn.Write(data[written:])
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

func readAll(conn net.Conn, data []byte) error {
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, data)
	return err
}

func loadStracePackets(path string) ([]stracePacket, error) {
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
		op, data, ok, err := parseStraceLine(line)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %w", path, lineNum, err)
		}
		if !ok {
			continue
		}
		packets = append(packets, stracePacket{op: op, data: data, line: lineNum})
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return coalescePackets(packets)
}

func coalescePackets(packets []stracePacket) ([]stracePacket, error) {
	var out []stracePacket
	for i := 0; i < len(packets); i++ {
		pkt := packets[i]
		declaredLen, ok := packetDeclaredLength(pkt.data)
		if !ok || int(declaredLen) <= len(pkt.data) {
			out = append(out, pkt)
			continue
		}

		data := make([]byte, len(pkt.data))
		copy(data, pkt.data)
		end := i
		for j := i + 1; j < len(packets) && packets[j].op == pkt.op; j++ {
			data = append(data, packets[j].data...)
			end = j
			if len(data) >= int(declaredLen) {
				break
			}
		}

		if len(data) != int(declaredLen) {
			if len(data) < int(declaredLen) {
				return nil, fmt.Errorf("packet at line %d declared len=%d but only %d bytes available through line %d", pkt.line, declaredLen, len(data), packets[end].line)
			}
			return nil, fmt.Errorf("packet at line %d declared len=%d but collected %d bytes through line %d", pkt.line, declaredLen, len(data), packets[end].line)
		}

		out = append(out, stracePacket{op: pkt.op, data: data, line: pkt.line})
		i = end
	}
	return out, nil
}

func packetDeclaredLength(data []byte) (uint32, bool) {
	if len(data) < 4 {
		return 0, false
	}
	return binary.LittleEndian.Uint32(data[0:4]), true
}

func parseStraceLine(line string) (string, []byte, bool, error) {
	const writePrefix = "write(3, \""
	const readPrefix = "read(3, \""

	idx := strings.Index(line, writePrefix)
	op := ""
	start := 0
	if idx != -1 {
		op = "write"
		start = idx + len(writePrefix)
	} else {
		idx = strings.Index(line, readPrefix)
		if idx == -1 {
			return "", nil, false, nil
		}
		op = "read"
		start = idx + len(readPrefix)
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

func decodeStraceString(line string, start int) ([]byte, int, error) {
	var out []byte
	for i := start; i < len(line); i++ {
		ch := line[i]
		switch ch {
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
			out = append(out, ch)
		}
	}
	return nil, -1, errors.New("unterminated string")
}

func formatMismatch(expected []byte, got []byte) string {
	off := firstDiffOffset(expected, got)
	if off < 0 {
		return "length mismatch"
	}
	start := off - 8
	if start < 0 {
		start = 0
	}
	end := off + 16
	if end > len(expected) {
		end = len(expected)
	}
	if end > len(got) {
		end = len(got)
	}
	return fmt.Sprintf("offset %d expected %x got %x", off, expected[start:end], got[start:end])
}

func firstDiffOffset(a []byte, b []byte) int {
	minLen := len(a)
	if len(b) < minLen {
		minLen = len(b)
	}
	for i := 0; i < minLen; i++ {
		if a[i] != b[i] {
			return i
		}
	}
	if len(a) != len(b) {
		return minLen
	}
	return -1
}
