package ldap

import (
	"fmt"
	"net"
	"strconv"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

func BenchmarkLegacyClientEnumerationWire(b *testing.B) {
	b.Run("groups", func(b *testing.B) {
		benchmarkLegacyEnumerationWire(b, Client.ListGroups, "group", "gidNumber")
	})
	b.Run("users", func(b *testing.B) {
		benchmarkLegacyEnumerationWire(b, Client.ListUsers, "user", "uidNumber")
	})
}

func benchmarkLegacyEnumerationWire[T any](b *testing.B, list func(Client) ([]*T, error), class, idAttr string) {
	b.Helper()
	const base = "dc=example,dc=test"
	spec := enumerationSpec[T]{class: class, idAttr: idAttr}
	for _, count := range []int{1, 100, 1000} {
		b.Run("rows="+strconv.Itoa(count), func(b *testing.B) {
			// Pre-encode replies; measure the client read and mapping, not fixture encoding.
			bodies := make([][]byte, 0, count+1)
			for i := range count {
				id := uint32(2001 + i)
				text := strconv.FormatUint(uint64(id), 10)
				bodies = append(bodies, spec.entry(enumerationRow{
					name: class + "-" + text, id: text, sid: enumerationBinarySID(id),
				}).Bytes())
			}
			done := ber.Encode(ber.ClassApplication, ber.TypeConstructed, ldap.ApplicationSearchResultDone, nil, "")
			done.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(0), ""))
			done.AppendChild(searchTestString(""))
			done.AppendChild(searchTestString(""))
			bodies = append(bodies, done.Bytes())

			local, peer := net.Pipe()
			conn := ldap.NewConn(local, false)
			conn.SetTimeout(10 * time.Second)
			conn.Start()
			client := NewClient(nil, &mockConnProvider{conn: conn, baseDN: base})
			replies := make(chan error)
			exited := make(chan struct{})
			stop := make(chan struct{})
			go func() {
				defer close(exited)
				for {
					err := writeEnumerationBenchmarkReply(peer, bodies)
					select {
					case replies <- err:
					case <-stop:
						return
					}
					if err != nil {
						return
					}
				}
			}()
			b.Cleanup(func() {
				close(stop)
				if err := peer.Close(); err != nil {
					b.Error(err)
				}
				<-exited
				if err := conn.Close(); err != nil {
					b.Error(err)
				}
			})

			b.ReportAllocs()
			for b.Loop() {
				rows, err := list(client)
				if err != nil || len(rows) != count {
					b.Fatalf("list %ss: got %d rows, want %d: %v", class, len(rows), count, err)
				}
				if err := <-replies; err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func writeEnumerationBenchmarkReply(peer net.Conn, bodies [][]byte) error {
	if err := peer.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return fmt.Errorf("set fixture deadline: %w", err)
	}
	packet, err := ber.ReadPacket(peer)
	if err != nil {
		return fmt.Errorf("read fixture request: %w", err)
	}
	if len(packet.Children) != 2 || packet.Children[1].Tag != ldap.ApplicationSearchRequest {
		return fmt.Errorf("expected a single unpaged search request")
	}
	id := packet.Children[0]
	envelope := ber.NewSequence("")
	idBytes := id.Bytes()
	for _, body := range bodies {
		envelope.Data.Reset()
		envelope.Data.Write(idBytes)
		envelope.Data.Write(body)
		if _, err := peer.Write(envelope.Bytes()); err != nil {
			return fmt.Errorf("write fixture response: %w", err)
		}
	}
	return nil
}
