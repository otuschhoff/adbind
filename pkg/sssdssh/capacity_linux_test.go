package sssdssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rsa"
	"math/big"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/sshkeys"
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

// Synthetic, resident-source public Serve components with bounded memory I/O,
// not stock-client, AD, host, or full Unix transport certification. Repeated
// requests reuse the fixture, not a persistent client connection.
func BenchmarkQueryCapacity(b *testing.B) {
	for _, scenario := range []struct {
		name   string
		large  bool
		code   identityquery.Code
		status uint32
	}{
		{name: "user_repeated_warm_fixture_records1_keys1"},
		{name: "user_records1_keys64_modulus1900", large: true},
		{name: "host_repeated_warm_fixture_records1_keys1"},
		{name: "denied_records1", code: identityquery.Denied, status: 13},
		{name: "unavailable_records1", code: identityquery.Unavailable, status: 5},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			public, keyErr := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public())
			if keyErr != nil {
				b.Fatal(keyErr)
			}
			keys := [][]byte{public.Marshal()}
			if scenario.large {
				keys = nil
				for i := range sshkeys.MaxKeys {
					// Parseable deterministic RSA public blobs stress the 128KiB
					// response budget; these are not deployed/generated key sizes.
					modulus := bytes.Repeat([]byte{0x41}, 1900)
					modulus[len(modulus)-1] = byte(2*i + 1)
					public, err := ssh.NewPublicKey(&rsa.PublicKey{N: new(big.Int).SetBytes(modulus), E: 65537})
					if err != nil {
						b.Fatal(err)
					}
					keys = append(keys, public.Marshal())
				}
				slices.SortFunc(keys, bytes.Compare)
			}
			host := scenario.name == "host_repeated_warm_fixture_records1_keys1"
			name, canonical, command := "alice", "alice@example.test", uint32(userKeys)
			if host {
				name, canonical, command = "host.example.test", "host.example.test", hostKeys
			}
			var calls atomic.Int64
			r, _ := sshResponder(b, func(scope *identityquery.Scope) {
				provider := func(context.Context) ([]sshkeys.Record, error) {
					calls.Add(1)
					if scenario.code != "" {
						return nil, &identityquery.Error{Code: scenario.code}
					}
					return []sshkeys.Record{{Name: name, Keys: keys}}, nil
				}
				scope.SSHUsers, scope.SSHHosts = provider, provider
			})
			wantBody := append(word(querytest.WireSize32(b, len(keys), 0)), word(0)...)
			for _, key := range keys {
				wantBody = append(wantBody, word(0)...)
				wantBody = append(wantBody, word(querytest.WireSize32(b, len(canonical), 1))...)
				wantBody = append(wantBody, []byte(canonical+"\x00")...)
				wantBody = append(wantBody, word(querytest.WireSize32(b, len(key), 0))...)
				wantBody = append(wantBody, key...)
			}
			cardinality := len(keys)
			if scenario.code != "" {
				wantBody, cardinality = nil, 0
			}
			frame, err := protocol.MarshalSSSDResponse(command, 0, sshRequest(name, "", ""))
			if err != nil {
				b.Fatal(err)
			}
			want, err := protocol.MarshalSSSDResponse(command, scenario.status, wantBody)
			if err != nil {
				b.Fatal(err)
			}
			conn := &capacityConn{Reader: bytes.NewReader(frame)}
			run := func() {
				conn.Reader.Reset(frame)
				conn.output.Reset()
				err := r.Serve(b.Context(), conn)
				if scenario.code == "" && err != nil || scenario.code != "" && identityquery.CodeOf(err) != scenario.code {
					b.Fatalf("classification: %v", err)
				}
				if !bytes.Equal(conn.output.Bytes(), want) {
					b.Fatalf("complete binary key/count mismatch: got %d want %d bytes", conn.output.Len(), len(want))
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
			if calls.Load() != int64(b.N) {
				b.Fatal("source work mismatch", calls.Load())
			}
			b.ReportMetric(float64(calls.Load())/float64(b.N), "source_calls/op")
			b.ReportMetric(float64(len(want)), "response_bytes/op")
			b.ReportMetric(float64(cardinality), "keys/op")
		})
	}
}
