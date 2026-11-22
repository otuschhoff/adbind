package sssdquery

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestSubIDObserverFragmentedResponse(t *testing.T) {
	left, right := net.Pipe()
	defer func() {
		if err := left.Close(); err != nil {
			t.Error(err)
		}
		if err := right.Close(); err != nil {
			t.Error(err)
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	if err := left.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := right.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	frame := binary.LittleEndian.AppendUint32(nil, 24)
	frame = binary.LittleEndian.AppendUint32(frame, 0x130)
	frame = append(frame, make([]byte, 16)...)
	done := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(right, make([]byte, len(frame)))
		done <- err
	}()
	counts := &subIDWireCounts{}
	conn := &subIDObservedConn{Conn: left, t: t, counts: counts}
	if _, err := conn.Write(frame[:18]); err != nil || counts.absent.Load() != 0 {
		t.Fatalf("incomplete response: %v", err)
	}
	if _, err := conn.Write(frame[18:]); err != nil || counts.absent.Load() != 1 {
		t.Fatalf("complete response: absent=%d, error=%v", counts.absent.Load(), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if counts.positive.Load() != 0 || counts.failed.Load() != 0 {
		t.Fatal("absence was incorrectly classified")
	}
}
