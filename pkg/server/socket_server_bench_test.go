//go:build !windows

package server

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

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
	client := startWinbindBenchmarkSocket(b, server)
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

func startWinbindBenchmarkSocket(b *testing.B, server *Server) *net.UnixConn {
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
