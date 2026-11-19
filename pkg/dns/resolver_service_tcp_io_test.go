package dns

import (
	"bytes"
	"context"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/netutil"
)

func TestResolverServiceTCPIOBoundaries(t *testing.T) {
	tests := []struct {
		name        string
		fault       string
		wantEvents  []string
		wantWritten string
	}{
		{
			name:       "read deadline failure",
			fault:      "read deadline",
			wantEvents: []string{"read deadline"},
		},
		{
			name:       "write deadline failure",
			fault:      "write deadline",
			wantEvents: []string{"read deadline", "read", "query a", "write deadline"},
		},
		{
			name:        "renewal failure with a buffered second frame",
			fault:       "renewal",
			wantEvents:  []string{"read deadline", "read", "query a", "write deadline", "write", "read deadline"},
			wantWritten: "\x00\x01a",
		},
		{
			name:        "short write ends the stream",
			fault:       "short write",
			wantEvents:  []string{"read deadline", "read", "query a", "write deadline", "write"},
			wantWritten: "\x00",
		},
		{
			name: "two successful pipelined frames",
			wantEvents: []string{
				"read deadline", "read", "query a", "write deadline", "write",
				"read deadline", "query b", "write deadline", "write", "read deadline", "read",
			},
			wantWritten: "\x00\x01a\x00\x01b",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn := &dnsTCPIOConn{input: bytes.NewReader([]byte("\x00\x01a\x00\x01b")), fault: tt.fault}
			service := &ResolverService{
				work: netutil.NewWork(netutil.Limits{}),
				query: func(_ context.Context, packet []byte) ([]byte, error) {
					conn.record("query " + string(packet))
					return packet, nil
				},
			}
			t.Cleanup(service.work.Stop)
			service.handleTCPConnection(conn)
			if !slices.Equal(conn.events, tt.wantEvents) {
				t.Errorf("I/O sequence = %q; want %q", conn.events, tt.wantEvents)
			}
			if got := conn.output.String(); got != tt.wantWritten {
				t.Errorf("written bytes = %q; want %q", got, tt.wantWritten)
			}
			if _, workers, reserved := service.work.Snapshot(); workers != 0 || reserved != 0 {
				t.Errorf("handler retained %d workers and %d bytes", workers, reserved)
			}
		})
	}
}

// Only the stream and deadline operations are available on this in-memory connection.
type dnsTCPIOConn struct {
	net.Conn
	input         *bytes.Reader
	output        bytes.Buffer
	events        []string
	fault         string
	readDeadlines int
}

var errDNSDeadlineFixture = errors.New("deadline setup failed")

func (c *dnsTCPIOConn) record(event string) {
	c.events = append(c.events, event)
}

func (c *dnsTCPIOConn) SetReadDeadline(time.Time) error {
	c.record("read deadline")
	c.readDeadlines++
	if c.fault == "read deadline" || (c.fault == "renewal" && c.readDeadlines == 2) {
		return errDNSDeadlineFixture
	}
	return nil
}

func (c *dnsTCPIOConn) SetWriteDeadline(time.Time) error {
	c.record("write deadline")
	if c.fault == "write deadline" {
		return errDNSDeadlineFixture
	}
	return nil
}

func (c *dnsTCPIOConn) Read(p []byte) (int, error) {
	c.record("read")
	return c.input.Read(p)
}

func (c *dnsTCPIOConn) Write(p []byte) (int, error) {
	c.record("write")
	if c.fault == "short write" {
		p = p[:1]
	}
	return c.output.Write(p)
}
