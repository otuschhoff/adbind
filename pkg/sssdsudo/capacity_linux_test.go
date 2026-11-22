package sssdsudo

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
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/sudorules"
)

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

// Synthetic public Serve component costs include v1 negotiation and one query
// per operation over bounded memory I/O. Resident fixtures are reused; no
// stock-client, AD, host, authorization-decision, or full transport claim.
func BenchmarkQueryCapacity(b *testing.B) {
	for _, scenario := range []struct {
		name   string
		large  bool
		code   identityquery.Code
		status uint32
		uid    uint32
	}{
		{name: "rules_repeated_warm_fixture_rules1_values2", uid: 20001},
		{name: "rules1_commands8_value16000", uid: 20001, large: true},
		{name: "uid_denied_rules1", uid: 20002, code: identityquery.Denied, status: 13},
		{name: "source_unavailable_rules1", uid: 20001, code: identityquery.Unavailable, status: 5},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			rule := fixtureRule("capacity")
			if scenario.large {
				rule.Attributes[2].Values = nil
				for i := range 8 {
					rule.Attributes[2].Values = append(rule.Attributes[2].Values, fmt.Sprintf("%06d", i)+strings.Repeat("x", 15994))
				}
			}
			var calls atomic.Int64
			r, _ := sudoResponder(b, func(scope *identityquery.Scope) {
				scope.Sudo = func(context.Context) ([]sudorules.Rule, error) {
					calls.Add(1)
					if scenario.code == identityquery.Unavailable {
						return nil, &identityquery.Error{Code: scenario.code}
					}
					return []sudorules.Rule{rule}, nil
				}
			})
			// Independently assemble the canonical attribute order and every value.
			attrs := []sudorules.Attribute{{Name: "cn", Values: []string{"capacity"}}, rule.Attributes[2], rule.Attributes[1], rule.Attributes[0]}
			wantBody := append(append(word(0), 0), word(1)...)
			wantBody = append(wantBody, word(querytest.WireSize32(b, len(attrs), 0))...)
			for _, attr := range attrs {
				wantBody = append(wantBody, []byte(attr.Name+"\x00")...)
				wantBody = append(wantBody, word(querytest.WireSize32(b, len(attr.Values), 0))...)
				for _, value := range attr.Values {
					wantBody = append(wantBody, []byte(value+"\x00")...)
				}
			}
			cardinality := 1
			if scenario.code != "" {
				wantBody, cardinality = word(scenario.status), 0
			}
			negotiation, err := protocol.MarshalSSSDResponse(1, 0, word(1))
			if err != nil {
				b.Fatal(err)
			}
			query, err := protocol.MarshalSSSDResponse(getRules, 0, requestBody("alice", scenario.uid))
			if err != nil {
				b.Fatal(err)
			}
			frame := append(append([]byte(nil), negotiation...), query...)
			wantQuery, err := protocol.MarshalSSSDResponse(getRules, 0, wantBody)
			if err != nil {
				b.Fatal(err)
			}
			want := append(append([]byte(nil), negotiation...), wantQuery...)
			conn := &capacityConn{Reader: bytes.NewReader(frame)}
			run := func() {
				conn.Reader.Reset(frame)
				conn.output.Reset()
				err := r.Serve(b.Context(), conn)
				if scenario.code == "" && err != nil || scenario.code != "" && identityquery.CodeOf(err) != scenario.code {
					b.Fatalf("classification: %v", err)
				}
				if !bytes.Equal(conn.output.Bytes(), want) {
					b.Fatalf("complete policy/count/operation errno mismatch: got %d want %d bytes", conn.output.Len(), len(want))
				}
			}
			run()
			calls.Store(0)
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				run()
			}
			b.StopTimer()
			wantCalls := int64(b.N)
			if scenario.code == identityquery.Denied {
				wantCalls = 0
			}
			if calls.Load() != wantCalls {
				b.Fatal("source work mismatch", calls.Load(), wantCalls)
			}
			b.ReportMetric(float64(calls.Load())/float64(b.N), "source_calls/op")
			b.ReportMetric(float64(len(want)), "response_bytes/op")
			b.ReportMetric(float64(cardinality), "rules/op")
		})
	}
}
