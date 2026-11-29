package sssdautofs

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// capacityConn measures public Serve with bounded memory I/O, not Unix transport.
type capacityConn struct {
	*bytes.Reader
	output bytes.Buffer
}

func (c *capacityConn) Write(p []byte) (int, error)    { return c.output.Write(p) }
func (*capacityConn) Close() error                     { return nil }
func (*capacityConn) LocalAddr() net.Addr              { return nil }
func (*capacityConn) RemoteAddr() net.Addr             { return nil }
func (*capacityConn) SetDeadline(time.Time) error      { return nil }
func (*capacityConn) SetReadDeadline(time.Time) error  { return nil }
func (*capacityConn) SetWriteDeadline(time.Time) error { return nil }

// BenchmarkQueryCapacity is a synthetic handler/component measurement. Sources
// are already resident; each operation runs one public Serve request to EOF.
// It does not certify stock clients, AD, host capacity, or full transport.
func BenchmarkQueryCapacity(b *testing.B) {
	for _, scenario := range []struct {
		name   string
		large  bool
		code   identityquery.Code
		status uint32
	}{
		{name: "key_repeated_warm_fixture_maps1_entries2"},
		{name: "snapshot_entries512_page128_value900", large: true},
		{name: "denied_maps1", code: identityquery.Denied, status: 13},
		{name: "unavailable_maps1", code: identityquery.Unavailable, status: 5},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			entries := []automountmap.Entry{{Key: "alice", Information: "server:/home/alice"}, {Key: "bob", Information: "server:/home/bob"}}
			if scenario.large {
				entries = make([]automountmap.Entry, 512)
				for i := range entries {
					entries[i] = automountmap.Entry{Key: fmt.Sprintf("key%04d", i), Information: "server:/" + strings.Repeat("x", 892)}
				}
			}
			maps := []automountmap.Map{{Name: "auto.home", Entries: entries}}
			var calls atomic.Int64
			var accounting identityquery.EnumerationAccounting
			r := lq063ResponderWithAccounting(b, func(scope *identityquery.Scope) {
				scope.Automount = func(context.Context) ([]automountmap.Map, error) {
					calls.Add(1)
					if scenario.code != "" {
						return nil, &identityquery.Error{Code: scenario.code}
					}
					return maps, nil
				}
			}, &accounting)
			command := uint32(getKey)
			request := append(lq063Sized(b, "auto.home"), lq063Sized(b, "alice")...)
			wantBody := append(word(querytest.WireSize32(b, len(entries[0].Information), 9)), word(querytest.WireSize32(b, len(entries[0].Information), 1))...)
			wantBody = append(wantBody, []byte(entries[0].Information+"\x00")...)
			cardinality := 1
			if scenario.large {
				command = getMap
				request = append(append(lq063Sized(b, "auto.home"), word(0)...), word(128)...)
				wantBody = word(128)
				for _, entry := range entries[:128] {
					keySize := querytest.WireSize32(b, len(entry.Key), 14)
					size := querytest.WireSize32(b, len(entry.Information), keySize)
					wantBody = append(wantBody, word(size)...)
					wantBody = append(wantBody, word(querytest.WireSize32(b, len(entry.Key), 1))...)
					wantBody = append(wantBody, []byte(entry.Key+"\x00")...)
					wantBody = append(wantBody, word(querytest.WireSize32(b, len(entry.Information), 1))...)
					wantBody = append(wantBody, []byte(entry.Information+"\x00")...)
				}
				cardinality = 128
				// 512*(921+64)=504320 snapshot bytes, under the unchanged 512KiB cap.
			}
			if scenario.code != "" {
				wantBody, cardinality = nil, 0
			}
			frame, err := protocol.MarshalSSSDResponse(command, 0, request)
			if err != nil {
				b.Fatal(err)
			}
			want, err := protocol.MarshalSSSDResponse(command, scenario.status, wantBody)
			if err != nil {
				b.Fatal(err)
			}
			conn := &capacityConn{Reader: bytes.NewReader(frame)}
			run := func() {
				conn.Reset(frame)
				conn.output.Reset()
				err := r.Serve(b.Context(), conn)
				if scenario.code == "" && err != nil || scenario.code != "" && identityquery.CodeOf(err) != scenario.code {
					b.Fatalf("classification: %v", err)
				}
				if !bytes.Equal(conn.output.Bytes(), want) {
					b.Fatalf("complete content/count mismatch: got %d want %d bytes", conn.output.Len(), len(want))
				}
			}
			leases := accounting.Usage()
			run()
			calls.Store(0)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				run()
			}
			b.StopTimer()
			if calls.Load() != int64(b.N) || accounting.Usage() != leases {
				b.Fatal("source work mismatch or leaked snapshot", calls.Load(), accounting.Usage(), leases)
			}
			b.ReportMetric(float64(calls.Load())/float64(b.N), "source_calls/op")
			b.ReportMetric(float64(len(want)), "response_bytes/op")
			b.ReportMetric(float64(cardinality), "records/op")
		})
	}
}
