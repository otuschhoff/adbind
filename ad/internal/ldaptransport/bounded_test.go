package ldaptransport

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/adbind/ad/internal/berwire"
	"github.com/otuschhoff/ldap/v3"
)

func TestValidateBERCompatibilityWrapper(t *testing.T) {
	if ProxyFrameLimit != berwire.SnapshotLimit {
		t.Fatal("snapshot bound changed across compatibility bridge")
	}
	for _, wire := range [][]byte{
		nil,
		{4, 0},
		{0x30, 0x80},
		{4, 0x84, 0, 0, 0, 1, 0},
		{4, 2, 1},
		append(boundedReply(), boundedReply()...),
		bytes.Repeat([]byte{0}, ProxyFrameLimit+1),
	} {
		got, want := ValidateBER(wire), berwire.Validate(wire)
		if (got == nil) != (want == nil) || got != nil && want != nil && got.Error() != want.Error() ||
			errors.Is(got, io.ErrUnexpectedEOF) != errors.Is(want, io.ErrUnexpectedEOF) {
			t.Fatalf("compatibility wrapper changed BER result for length %d: got=%v want=%v", len(wire), got, want)
		}
	}
}

func boundedReply() []byte {
	packet := ber.NewSequence("LDAPMessage")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, 2, int64(1), "id"))
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "done")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, 10, int64(0), "code"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, 4, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, 4, "", "diagnostic"))
	packet.AppendChild(op)
	return packet.Bytes()
}

func TestProxyFramesPreserveFragmentedAndCoalescedWire(t *testing.T) {
	left, right := net.Pipe()
	defer func() { _ = left.Close() }()
	defer func() { _ = right.Close() }()
	conn := ProxyFrames(left)
	wire := append(boundedReply(), boundedReply()...)
	done := make(chan error, 1)
	go func() {
		for _, value := range wire {
			if _, err := right.Write([]byte{value}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	output := make([]byte, len(wire))
	if _, err := io.ReadFull(conn, output); err != nil || !bytes.Equal(wire, output) {
		t.Fatal("bounded transport changed BER framing", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestProxyFramesRejectLengthsNestingAndMalformedResponse(t *testing.T) {
	for _, input := range [][]byte{
		{0x30, 0x84, 0x7f, 0xff, 0xff, 0xff},
		{0x30, 0x80},
		{0x30, 7, 2, 1, 1, 0x64, 2, 4, 0},
		{0x30, 5, 2, 1, 1, 0x65, 0},
	} {
		left, right := net.Pipe()
		done := make(chan struct{})
		go func() { defer close(done); _, _ = right.Write(input); _ = right.Close() }()
		if _, err := ProxyFrames(left).Read(make([]byte, 32)); err == nil {
			t.Fatal("unsafe upstream frame accepted", input)
		}
		_ = left.Close()
		<-done
	}
	inner := []byte{4, 0}
	for range 9 {
		p := ber.NewSequence("nested")
		p.Data.Write(inner)
		inner = p.Bytes()
	}
	if berwire.Bounded(inner) == nil {
		t.Fatal("upstream BER nesting was unbounded")
	}
	if berwire.Bounded(bytes.Repeat([]byte{4, 0}, 8192)) != nil || berwire.Bounded(bytes.Repeat([]byte{4, 0}, 8193)) == nil {
		t.Fatal("upstream node threshold mismatch")
	}
}

func FuzzProxyResponseBounds(f *testing.F) {
	f.Add(boundedReply())
	f.Add([]byte{0x30, 0x84, 255, 255, 255, 255})
	f.Fuzz(func(_ *testing.T, input []byte) {
		if len(input) > ProxyFrameLimit {
			return
		}
		frame, header, err := readLDAPEnvelope(bytes.NewReader(input), ProxyFrameLimit)
		if err == nil && berwire.Bounded(frame[header:]) == nil {
			_ = proxyResponseShape(frame)
		}
	})
}

func TestProxyResponseRejectsNumericTruncationAndWrongConstructedTags(t *testing.T) {
	numericReply := func(id, code int64) []byte {
		packet := ber.NewSequence("LDAPMessage")
		packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "id"))
		done := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "done")
		done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "code"))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "dn"))
		done.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnostic"))
		packet.AppendChild(done)
		return packet.Bytes()
	}
	for _, code := range []int64{-1, 65536} {
		if proxyResponseShape(numericReply(1, code)) == nil {
			t.Fatal("result code could truncate to a different outcome", code)
		}
	}
	for _, id := range []int64{-1, 0x80000000} {
		if proxyResponseShape(numericReply(id, 0)) == nil {
			t.Fatal("out-of-range message ID accepted", id)
		}
	}
	packet := ber.NewSequence("LDAPMessage")
	packet.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, 1, "id"))
	entry := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultEntry, nil, "entry")
	entry.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "dn"))
	entry.AppendChild(ber.Encode(ber.ClassUniversal, ber.TypePrimitive, ber.TagSequence, nil, "invalid attributes"))
	packet.AppendChild(entry)
	if proxyResponseShape(packet.Bytes()) == nil {
		t.Fatal("primitive attribute sequence became a false empty entry")
	}
}
