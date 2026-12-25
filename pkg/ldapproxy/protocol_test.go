package ldapproxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"

	"github.com/otuschhoff/ldap/v3"
)

func wireSearch(t testing.TB, id int32) []byte {
	t.Helper()
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 3, nil, "search")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, 4, "DC=example,DC=test", "base"))
	for _, field := range []struct {
		tag   ber.Tag
		value int64
	}{{10, 2}, {10, 0}, {2, 0}, {2, 1}} {
		op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, field.tag, field.value, "field"))
	}
	op.AppendChild(ber.NewBoolean(ber.ClassUniversal, ber.TypePrimitive, 1, false, "typesOnly"))
	filter, err := ldap.CompileFilter("(objectClass=*)")
	if err != nil {
		t.Fatal(err)
	}
	op.AppendChild(filter)
	attributes := ber.NewSequence("attributes")
	attributes.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, 4, "cn", "attribute"))
	op.AppendChild(attributes)
	return envelope(id, op).Bytes()
}

func rawDial(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", strings.TrimPrefix(address, "ldap://"), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	})
	if err := conn.SetDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	return conn
}

func writeWire(t *testing.T, writer io.Writer, data []byte) {
	t.Helper()
	n, err := writer.Write(data)
	if err != nil || n != len(data) {
		t.Fatalf("write LDAP fixture: wrote %d of %d bytes: %v", n, len(data), err)
	}
}

func reply(t *testing.T, conn net.Conn, id int64, code int64) {
	t.Helper()
	packet, err := ber.ReadPacket(conn)
	if err != nil || len(packet.Children) < 2 || packet.Children[0].Value != id || len(packet.Children[1].Children) == 0 || packet.Children[1].Children[0].Value != code {
		t.Fatalf("invalid response id/code (%d/%d): %+v %v", id, code, packet, err)
	}
}

func TestFragmentedAndCoalescedRequestsPreserveIDs(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	conn := rawDial(t, fixture(t, server))
	first := wireSearch(t, 1)
	for _, octet := range first {
		if _, err := conn.Write([]byte{octet}); err != nil {
			t.Fatal(err)
		}
	}
	reply(t, conn, 1, 52)
	if _, err := conn.Write(append(wireSearch(t, 2), wireSearch(t, 3)...)); err != nil {
		t.Fatal(err)
	}
	ids := map[int64]bool{}
	for range 2 {
		packet, err := ber.ReadPacket(conn)
		if err != nil {
			t.Fatal(err)
		}
		id, ok := packet.Children[0].Value.(int64)
		if !ok || id < 2 || id > 3 || ids[id] {
			t.Fatal("coalesced operation IDs intermingled")
		}
		ids[id] = true
	}
}

func TestAbandonAndFailedRebindCancelOldOperations(t *testing.T) {
	for _, rebind := range []bool{false, true} {
		t.Run(map[bool]string{false: "abandon", true: "rebind"}[rebind], func(t *testing.T) {
			server := prepare(t, "127.0.0.1", true)
			started, canceled := make(chan struct{}), make(chan struct{})
			server.search = func(ctx context.Context, _ Query) error {
				close(started)
				<-ctx.Done()
				close(canceled)
				return ctx.Err()
			}
			conn := rawDial(t, fixture(t, server))
			writeWire(t, conn, wireSearch(t, 1))
			<-started
			if rebind {
				bind := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 0, nil, "bind")
				bind.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, 2, int64(3), "version"))
				bind.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, 4, "user", "name"))
				bind.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, "synthetic", "password"))
				writeWire(t, conn, envelope(2, bind).Bytes())
				reply(t, conn, 2, 52)
				writeWire(t, conn, wireSearch(t, 3))
				reply(t, conn, 3, 50)
			} else {
				abandon := ber.Encode(ber.ClassApplication, ber.TypePrimitive, 16, nil, "abandon")
				abandon.Data.Write([]byte{1})
				writeWire(t, conn, envelope(2, abandon).Bytes())
			}
			select {
			case <-canceled:
			case <-time.After(time.Second):
				t.Fatal("old operation was not canceled")
			}
			// A completed Abandon does not produce a response under either ID.
			if err := conn.SetReadDeadline(time.Now().Add(30 * time.Millisecond)); err != nil {
				t.Fatal(err)
			}
			var data [1]byte
			if n, err := conn.Read(data[:]); n != 0 || err == nil {
				t.Fatal("abandoned/old-identity operation emitted a response")
			}
		})
	}
}

func TestStartTLSAndDuplicateIDsCannotCrossOutstandingOperations(t *testing.T) {
	for _, duplicate := range []bool{false, true} {
		server := prepare(t, "127.0.0.1", true)
		started := make(chan struct{})
		server.search = func(ctx context.Context, _ Query) error { close(started); <-ctx.Done(); return ctx.Err() }
		conn := rawDial(t, fixture(t, server))
		writeWire(t, conn, wireSearch(t, 1))
		<-started
		if duplicate {
			writeWire(t, conn, wireSearch(t, 1))
			reply(t, conn, 0, 2)
		} else {
			extended := ber.Encode(ber.ClassApplication, ber.TypeConstructed, 23, nil, "extended")
			extended.AppendChild(ber.NewString(ber.ClassContext, ber.TypePrimitive, 0, StartTLSOID, "OID"))
			writeWire(t, conn, envelope(2, extended).Bytes())
			reply(t, conn, 2, 1)
		}
		if err := conn.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOversizedAndMalformedFramesNeverReachBackend(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	var calls atomic.Int32
	server.search = func(context.Context, Query) error { calls.Add(1); return nil }
	address := fixture(t, server)
	for _, invalid := range [][]byte{{0x30, 0x84, 0, 16, 0, 0}, {0x30, 0x84, 255, 255, 255, 255}, {0x30, 0x80}, {0x30, 0x85, 0, 0, 0, 0, 1}, {0x31, 1, 0}, {0x30, 3, 2, 1, 0}} {
		conn := rawDial(t, address)
		writeWire(t, conn, invalid)
		var output [256]byte
		if _, readErr := conn.Read(output[:]); readErr != nil &&
			!errors.Is(readErr, io.EOF) &&
			!errors.Is(readErr, net.ErrClosed) &&
			!isConnectionResetError(readErr) {
			t.Fatalf("malformed frame response: %v", readErr)
		}
		if closeErr := conn.Close(); closeErr != nil {
			t.Fatal(closeErr)
		}
	}
	if calls.Load() != 0 {
		t.Fatal("malformed or oversized frames reached a directory backend")
	}
	for _, invalid := range [][]byte{nil, {0x30, 0x80}, {0x30, 0x82, 0, 4, 0}} {
		if _, err := message(invalid); err == nil {
			t.Fatal("invalid message accepted")
		}
	}
	exact := append([]byte{0x30, 0x84, 0, 15, 255, 250}, make([]byte, MaxFrame-6)...)
	if frame, err := readFrame(bytes.NewReader(exact)); err != nil || len(frame) != MaxFrame {
		t.Fatal("exact frame allocation boundary rejected", err)
	}
}

func TestFilterComplexityAndAdmissionAreBounded(t *testing.T) {
	server := prepare(t, "127.0.0.1", true)
	filter, err := ldap.CompileFilter(strings.Repeat("(!", 18) + "(cn=a)" + strings.Repeat(")", 18))
	if err != nil {
		t.Fatal(err)
	}
	q := Query{BaseDN: "DC=example,DC=test", Attributes: []string{"cn"}, Filter: filter.Bytes()}
	if err := server.restrict(&q); err == nil {
		t.Fatal("excess filter depth accepted")
	}
	server.limits.MaxBytes = bufferCredit - 1
	conn := rawDial(t, fixture(t, server))
	writeWire(t, conn, wireSearch(t, 1))
	var output [1]byte
	if _, err := conn.Read(output[:]); err == nil {
		t.Fatal("connection admitted without frame memory credit")
	}
}

func FuzzBoundedLDAPMessage(f *testing.F) {
	f.Add([]byte{0x30, 5, 2, 1, 1, 0x42, 0})
	f.Add([]byte{0x30, 0x84, 255, 255, 255, 255})
	f.Add(wireSearch(f, 1))
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > MaxFrame {
			return
		}
		request, err := message(input)
		if err == nil && request.id <= 0 {
			t.Fatal("invalid ID accepted")
		}
		if err == nil && request.controls {
			_, _ = pageControl(request.controlData)
		}
		_, _ = readFrame(bytes.NewReader(input))
		if err != nil || request.op.tag != 0x63 {
			return
		}
		q, err := query(request.op.data)
		if err != nil {
			return
		}
		filter, rest, err := take(q.Filter)
		if err != nil || len(rest) != 0 {
			return
		}
		nodes := 0
		if validateFilter(filter, 0, &nodes, func(string) bool { return true }) != nil {
			return
		}
		cacheEligible(q)
		objectPredicate(q)
		queryKey(q)
	})
}

func TestReadFrameTruncationKeepsIOCause(t *testing.T) {
	if _, err := readFrame(bytes.NewReader([]byte{0x30, 2, 1})); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal("truncated frame lost IO error", err)
	}
}

func TestSearchResultNilGuardsMultiControlAndPageControlBooleanConformity(t *testing.T) {
	// searchResult must reject nil result, nil entry, nil attribute, and >1 controls.
	if _, err := searchResult(1, nil, nil); err == nil {
		t.Fatal("searchResult(nil) succeeded")
	}
	if _, err := searchResult(1, &ldap.SearchResult{Entries: []*ldap.Entry{nil}}, nil); err == nil {
		t.Fatal("searchResult(nil entry) succeeded")
	}
	if _, err := searchResult(1, &ldap.SearchResult{Entries: []*ldap.Entry{{DN: "CN=a,DC=test", Attributes: []*ldap.EntryAttribute{nil}}}}, nil); err == nil {
		t.Fatal("searchResult(nil attr) succeeded")
	}
	multiCtrl := &ldap.SearchResult{
		Controls: []ldap.Control{ldap.NewControlPaging(10), ldap.NewControlPaging(10)},
	}
	if _, err := searchResult(1, multiCtrl, nil); err == nil {
		t.Fatal("searchResult(>1 controls) silently dropped trailing controls")
	}

	// trustedLocal must safely return false for nil peer.
	if trustedLocal(netip.MustParseAddr("127.0.0.1"), nil, true) {
		t.Fatal("trustedLocal(nil peer) returned true")
	}

	// pageControl must enforce RFC 4511 / X.690 1-byte BER BOOLEAN for criticality.
	buildPageControl := func(critBytes []byte) []byte {
		ctrl := ber.NewSequence("control")
		ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, ldap.ControlTypePaging, "oid"))
		if critBytes != nil {
			b := ber.Encode(ber.ClassUniversal, ber.TypePrimitive, ber.TagBoolean, nil, "criticality")
			b.Data.Write(critBytes)
			ctrl.AppendChild(b)
		}
		valSeq := ber.NewSequence("paging")
		valSeq.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, int64(100), "size"))
		valSeq.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "cookie"))
		ctrl.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, string(valSeq.Bytes()), "value"))
		return ctrl.Bytes()
	}
	if pr, err := pageControl(buildPageControl([]byte{0xff})); err != nil || pr.Size != 100 {
		t.Fatalf("pageControl(1-byte bool) = (%+v, %v), want Size=100", pr, err)
	}
	if _, err := pageControl(buildPageControl([]byte{})); err == nil {
		t.Fatal("pageControl accepted 0-byte BOOLEAN criticality")
	}
	if _, err := pageControl(buildPageControl([]byte{0xff, 0x00})); err == nil {
		t.Fatal("pageControl accepted 2-byte BOOLEAN criticality")
	}

	// queryKey streaming SHA-256 must be deterministic and attribute-order invariant.
	filter, err := ldap.CompileFilter("(cn=alice)")
	if err != nil {
		t.Fatal(err)
	}
	q1 := Query{BaseDN: "DC=example,DC=test", Scope: 2, Size: 500, Time: 5, Attributes: []string{"uid", "cn"}, Filter: filter.Bytes()}
	q2 := Query{BaseDN: "DC=example,DC=test", Scope: 2, Size: 500, Time: 5, Attributes: []string{"cn", "uid"}, Filter: filter.Bytes()}
	q3 := Query{BaseDN: "DC=example,DC=test", Scope: 2, Size: 500, Time: 5, TypesOnly: true, Attributes: []string{"cn", "uid"}, Filter: filter.Bytes()}
	k1, k2, k3 := queryKey(q1), queryKey(q2), queryKey(q3)
	if k1 == ([32]byte{}) || k1 != k2 || k1 == k3 {
		t.Fatalf("queryKey invariance failed: k1=%x k2=%x k3=%x", k1, k2, k3)
	}
}
