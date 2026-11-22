package sssdssh

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
)

func TestSSHObservedConnFragmentedRequest(t *testing.T) {
	body := binary.LittleEndian.AppendUint32(nil, 0)
	body = binary.LittleEndian.AppendUint32(body, 6)
	body = append(body, []byte("alice\x00")...)
	frame := binary.LittleEndian.AppendUint32(nil, querytest.WireSize32(t, len(body), 16))
	frame = binary.LittleEndian.AppendUint32(frame, 0x11)
	frame = append(frame, make([]byte, 8)...)
	frame = append(frame, body...)
	observed := make(chan sshStockRequest, 1)
	conn := &sshObservedConn{
		Conn:     &capacityConn{Reader: bytes.NewReader(frame)},
		observed: observed,
		t:        t,
	}
	buffer := make([]byte, len(frame))
	if n, err := conn.Read(buffer[:18]); err != nil || n != 18 {
		t.Fatalf("first fragment: %d, %v", n, err)
	}
	if len(observed) != 0 {
		t.Fatal("incomplete frame was observed")
	}
	if n, err := conn.Read(buffer[18:]); err != nil || n != len(frame)-18 {
		t.Fatalf("second fragment: %d, %v", n, err)
	}
	select {
	case got := <-observed:
		if got.command != 0x11 || got.flags != 0 || got.name != "alice" || got.alias != "" || got.domain != "" {
			t.Fatalf("unexpected request: %+v", got)
		}
	default:
		t.Fatal("complete request was not observed")
	}
}
