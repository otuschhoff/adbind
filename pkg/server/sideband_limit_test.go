//go:build !windows

package server

import (
	"bufio"
	"bytes"
	"net"
	"strconv"
	"testing"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestOptionalSidebandExactByteLimit(t *testing.T) {
	for _, length := range []int{maxSidebandBytes, maxSidebandBytes + 1} {
		t.Run(strconv.Itoa(length), func(t *testing.T) {
			data := bytes.Repeat([]byte("U1\n"), (length-1)/3)
			data = append(data, bytes.Repeat([]byte("\n"), length-1-len(data))...)
			data = append(data, 0)
			left, right := net.Pipe()
			defer closeSocketFixture(t, left)
			defer closeSocketFixture(t, right)
			result := readRequestSideband(nil, left, bufio.NewReader(bytes.NewReader(data)), protocol.WinbindCmdUnixIDsToSIDs)
			if length == maxSidebandBytes {
				if !bytes.Equal(result, data) {
					t.Fatalf("exact %d-byte sideband rejected", length)
				}
			} else if result != nil {
				t.Fatalf("%d-byte sideband exceeded limit", length)
			}
		})
	}
}
