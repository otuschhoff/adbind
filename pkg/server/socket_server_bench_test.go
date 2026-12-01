//go:build !windows

package server

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/handlers"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func BenchmarkWinbindCachedLookup(b *testing.B) {
	stores := persist.NewOwner(nil)
	if _, err := stores.Open(b.TempDir()); err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := stores.Close(); err != nil {
			b.Error(err)
		}
	})
	const dnsDomain = "example.test"
	const sid = "S-1-5-21-5-7-6-1001"
	writer := ldapcache.Writer{State: ldapcache.NewState(nil, stores)}
	entries := []*ldap.Entry{
		ldap.NewEntry("CN=alice,DC=example,DC=test", map[string][]string{
			"objectClass": {"user"}, "sAMAccountName": {"alice"}, "uidNumber": {"1001"},
			"gidNumber": {"2001"}, "objectSid": {sid},
		}),
		ldap.NewEntry("CN=staff,DC=example,DC=test", map[string][]string{
			"objectClass": {"group"}, "sAMAccountName": {"staff"}, "gidNumber": {"2001"},
			"objectSid": {"S-1-5-21-5-7-6-2001"}, "groupType": {"-2147483646"},
			"member": {"CN=alice,DC=example,DC=test"},
		}),
	}
	for _, entry := range entries {
		if err := writer.SaveProjectedEntry("dc."+dnsDomain, entry, []string{"*"}); err != nil {
			b.Fatal(err)
		}
	}
	owner, err := domain.New(nil, domain.Config{
		CacheWriter: writer, DNSDomain: dnsDomain, KerberosKeytab: "unused", KerberosPrincipal: "unused",
	})
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if err := owner.Close(); err != nil {
			b.Error(err)
		}
	})
	const version = 33
	handler, err := handlers.NewDomainHandler(nil, owner, owner, "EXAMPLE", dnsDomain, version, nil)
	if err != nil {
		b.Fatal(err)
	}
	commands, err := protocol.NativeCommands(version)
	if err != nil {
		b.Fatal(err)
	}
	for _, lookup := range []struct {
		name string
		args []byte
	}{
		{"GETPWNAM", []byte("EXAMPLE\\alice")},
		{"GETGRGID", binary.LittleEndian.AppendUint32(nil, 2001)},
		{"LOOKUPSID", []byte(sid)},
	} {
		var request [2136]byte
		found := false
		for _, command := range commands {
			if command.Name == lookup.name {
				binary.LittleEndian.PutUint32(request[4:], command.Wire)
				found = true
				break
			}
		}
		if !found {
			b.Fatalf("missing native command %s", lookup.name)
		}
		binary.LittleEndian.PutUint32(request[:], uint32(len(request)))
		offset, _, _ := protocol.NativeRequestLayout(uint32(len(request)))
		copy(request[offset:], lookup.args)

		for _, mode := range []string{"persistent", "one-shot"} {
			b.Run(lookup.name+"/"+mode, func(b *testing.B) {
				benchmarkCachedLookupSocket(b, handler, request[:], mode == "one-shot")
			})
		}
	}
}

func benchmarkCachedLookupSocket(b *testing.B, handler RequestHandler, request []byte, oneShot bool) {
	b.Helper()
	server, err := NewServer(nil, "", handler)
	if err != nil {
		b.Fatal(err)
	}
	addr := &net.UnixAddr{Name: filepath.Join(b.TempDir(), "socket"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		b.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.AcceptUnix()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					b.Error(err)
				}
				return
			}
			server.handleConnection(conn)
		}
	}()
	b.Cleanup(func() {
		if err := listener.Close(); err != nil {
			b.Error(err)
		}
		<-done
	})
	dial := func() *net.UnixConn {
		client, err := net.DialUnix("unix", nil, addr)
		if err != nil {
			b.Fatal(err)
		}
		return client
	}
	client := dial()
	defer func() {
		if client != nil {
			closeSocketConnection(nil, client)
		}
	}()
	var header [8]byte
	var body [8192]byte
	exchange := func(client *net.UnixConn) {
		if n, err := client.Write(request); err != nil || n != len(request) {
			b.Fatalf("request write: %d bytes: %v", n, err)
		}
		if _, err := io.ReadFull(client, header[:]); err != nil {
			b.Fatal(err)
		}
		length, result := binary.LittleEndian.Uint32(header[:]), binary.LittleEndian.Uint32(header[4:])
		if length < uint32(len(header)) || length > uint32(len(header)+len(body)) || result != protocol.WinbindResultOK {
			b.Fatalf("unexpected reply: length=%d result=%d", length, result)
		}
		if _, err := io.ReadFull(client, body[:int(length)-len(header)]); err != nil {
			b.Fatal(err)
		}
	}
	// Warm directory state and verify that the actual handler succeeds.
	exchange(client)
	if oneShot {
		closeSocketConnection(nil, client)
		client = nil
	}
	b.ReportAllocs()
	for b.Loop() {
		if oneShot {
			client = dial()
		}
		exchange(client)
		if oneShot {
			closeSocketConnection(nil, client)
			client = nil
		}
	}
}

func BenchmarkWinbindSocketReply(b *testing.B) {
	for _, members := range []int{0, 100, 2_185, 10_000} {
		b.Run(strconv.Itoa(members), func(b *testing.B) {
			benchmarkWinbindSocketReply(b, members)
		})
	}
}

func benchmarkWinbindSocketReply(b *testing.B, members int) {
	b.Helper()
	const requestSize = 1824
	request := make([]byte, requestSize)
	binary.LittleEndian.PutUint32(request, requestSize)
	binary.LittleEndian.PutUint32(request[4:], protocol.WinbindCmdInterfaceVersion)
	extra := bytes.Repeat([]byte("fixture-member,"), members)
	resp := new(protocol.WinbinddResponse)
	resp.Result, resp.ExtraData = protocol.WinbindResultOK, extra
	wire, err := resp.Serialize()
	if err != nil {
		b.Fatal(err)
	}
	server, err := NewServer(nil, "", &mockHandler{handleFunc: func(*protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
		return resp, nil
	}})
	if err != nil {
		b.Fatal(err)
	}
	client := startWinbindFixtureSocket(b, server)
	got := make([]byte, len(wire))
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		if n, err := client.Write(request); err != nil || n != len(request) {
			b.Fatalf("request write: %d bytes: %v", n, err)
		}
		if _, err := io.ReadFull(client, got); err != nil {
			b.Fatal(err)
		}
	}
	if !bytes.Equal(got, wire) {
		b.Fatal("reply differs from serialized frame")
	}
}

func startWinbindFixtureSocket(b testing.TB, server *Server) *net.UnixConn {
	b.Helper()
	addr := &net.UnixAddr{Name: filepath.Join(b.TempDir(), "socket"), Net: "unix"}
	listener, err := net.ListenUnix("unix", addr)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		if closeErr := listener.Close(); closeErr != nil {
			b.Error(closeErr)
		}
	})
	client, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		b.Fatal(err)
	}
	conn, err := listener.AcceptUnix()
	if err != nil {
		closeSocketConnection(nil, client)
		b.Fatal(err)
	}
	if err := client.SetDeadline(time.Now().Add(2 * time.Minute)); err != nil {
		closeSocketConnection(nil, client)
		closeSocketConnection(nil, conn)
		b.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.handleConnection(conn)
	}()
	b.Cleanup(func() {
		closeSocketConnection(nil, client)
		<-done
	})
	return client
}
