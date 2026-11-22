package sssdsudo

import (
	"bytes"
	"encoding/binary"
	"sync/atomic"
	"testing"
)

func TestSudoObservedConnFragmentedFrames(t *testing.T) {
	request := binary.LittleEndian.AppendUint32(nil, 26)
	request = binary.LittleEndian.AppendUint32(request, 193)
	request = append(request, make([]byte, 8)...)
	request = binary.LittleEndian.AppendUint32(request, 20001)
	request = append(request, []byte("alice\x00")...)
	response := binary.LittleEndian.AppendUint32(nil, 25)
	response = binary.LittleEndian.AppendUint32(response, 193)
	response = append(response, make([]byte, 17)...)
	var largest atomic.Uint32
	observed := make(chan sudoStockRequest, 1)
	underlying := &capacityConn{Reader: bytes.NewReader(request)}
	conn := &sudoObservedConn{Conn: underlying, observed: observed, largest: &largest, t: t}
	buffer := make([]byte, len(request))
	if n, err := conn.Read(buffer[:18]); err != nil || n != 18 {
		t.Fatalf("first request fragment: %d, %v", n, err)
	}
	if len(observed) != 0 {
		t.Fatal("incomplete request was observed")
	}
	if n, err := conn.Read(buffer[18:]); err != nil || n != len(request)-18 {
		t.Fatalf("second request fragment: %d, %v", n, err)
	}
	select {
	case got := <-observed:
		if got.command != 193 || got.uid != 20001 || got.name != "alice" {
			t.Fatalf("unexpected request: %+v", got)
		}
	default:
		t.Fatal("complete request was not observed")
	}
	if _, err := conn.Write(response[:18]); err != nil || largest.Load() != 0 {
		t.Fatalf("incomplete response: %v", err)
	}
	if _, err := conn.Write(response[18:]); err != nil || largest.Load() != 25 {
		t.Fatalf("complete response: largest=%d, error=%v", largest.Load(), err)
	}
	if !bytes.Equal(underlying.output.Bytes(), response) {
		t.Fatal("observer changed the response bytes")
	}
}
