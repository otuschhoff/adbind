package automount

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

type dbusReadFailure struct {
	err error
}

func (reader dbusReadFailure) Read([]byte) (int, error) { return 0, reader.err }

func dbusPaddingFixture(order binary.ByteOrder, memberLength uint8) ([]byte, int) {
	member := strings.Repeat("M", int(memberLength))
	// A method call needs only Path and Member. Keep their wire order fixed so
	// the final padding does not depend on Go map iteration in the encoder.
	wire := make([]byte, 16)
	wire[0], wire[1], wire[3] = 'l', byte(dbus.TypeMethodCall), 1
	if order == binary.BigEndian {
		wire[0] = 'B'
	}
	order.PutUint32(wire[8:12], 1)
	headers := []byte{
		byte(dbus.FieldPath), 1, 'o', 0, 0, 0, 0, 0, '/', 0,
		0, 0, 0, 0, 0, 0,
		byte(dbus.FieldMember), 1, 's', 0, 0, 0, 0, 0,
	}
	order.PutUint32(headers[4:8], 1)
	order.PutUint32(headers[20:24], uint32(memberLength))
	headers = append(headers, member...)
	headers = append(headers, 0)
	const memberHeaderLength = 25 // fixed headers plus the member string terminator
	order.PutUint32(wire[12:16], memberHeaderLength+uint32(memberLength))
	wire = append(wire, headers...)
	headerEnd := len(wire)
	wire = append(wire, make([]byte, (8-headerEnd%8)%8)...)
	return wire, headerEnd
}

func TestDBusDecoderPaddingReadErrors(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		wire, headerEnd := dbusPaddingFixture(order, 1)
		for _, failure := range []struct {
			name string
			err  error
		}{
			{"closed", net.ErrClosed},
			{"eof", io.EOF},
			{"unexpected_eof", io.ErrUnexpectedEOF},
			{"wrapped_closed", fmt.Errorf("fixture: %w", net.ErrClosed)},
			{"other_reader_error", errors.New("fixture read failure")},
		} {
			for prefix := 0; prefix < len(wire)-headerEnd; prefix++ {
				t.Run(fmt.Sprintf("%s/%s/partial_%d", order, failure.name, prefix), func(t *testing.T) {
					reader := io.MultiReader(bytes.NewReader(wire[:headerEnd+prefix]), dbusReadFailure{failure.err})
					message, err := dbus.DecodeMessage(reader)
					if message != nil || !errors.Is(err, failure.err) {
						t.Fatalf("padding failure must return the original error and no message: message=%v err=%v", message, err)
					}
				})
			}
		}
	}
}

func TestDBusDecoderPaddingAndStreamBoundaries(t *testing.T) {
	for _, order := range []binary.ByteOrder{binary.LittleEndian, binary.BigEndian} {
		for length := uint8(1); length <= 8; length++ {
			t.Run(fmt.Sprintf("%s/member_%d", order, length), func(t *testing.T) {
				member := strings.Repeat("M", int(length))
				wire, _ := dbusPaddingFixture(order, length)
				reader := bytes.NewReader(append(bytes.Clone(wire), wire...))
				for range 2 {
					message, err := dbus.DecodeMessage(reader)
					if err != nil {
						t.Fatal(err)
					}
					if message.Type != dbus.TypeMethodCall || message.Serial() != 1 ||
						message.Headers[dbus.FieldPath].Value() != dbus.ObjectPath("/") ||
						message.Headers[dbus.FieldMember].Value() != member || len(message.Body) != 0 {
						t.Fatalf("valid message changed: %v", message)
					}
				}
				if reader.Len() != 0 {
					t.Fatal("decoder left bytes after two messages")
				}
				for cut := range len(wire) {
					message, err := dbus.DecodeMessage(bytes.NewReader(wire[:cut]))
					if err == nil || message != nil {
						t.Fatalf("truncation at byte %d returned success: message=%v err=%v", cut, message, err)
					}
				}
			})
		}
	}
}
