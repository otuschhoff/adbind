package sssdquery

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestSSSDPeerDisconnectCancelsDirectoryWorkAndReleasesCursors(t *testing.T) {
	service, _ := querytest.New(t)
	var block atomic.Bool
	entered := make(chan struct{})
	r, err := NewWithEnumeration("debian12-amd64", func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		if block.Load() {
			close(entered)
			<-ctx.Done()
			return ctx.Err()
		}
		return read(ctx, service)
	}, netutil.Limits{}, true)
	if err != nil {
		t.Fatal(err)
	}
	address := &net.UnixAddr{Name: filepath.Join(t.TempDir(), "pipe"), Net: "unix"}
	listener, err := net.ListenUnix("unix", address)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSSSDFixture(t, listener)
	client, err := net.DialUnix("unix", nil, address)
	if err != nil {
		t.Fatal(err)
	}
	defer closeSSSDFixture(t, client)
	conn, err := listener.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	defer closeSSSDFixture(t, conn)
	done := make(chan error, 1)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { done <- r.Serve(ctx, conn) }()
	send := func(command uint32, body []byte) {
		t.Helper()
		frame, err := protocol.MarshalSSSDResponse(command, 0, body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Write(frame); err != nil {
			t.Fatal(err)
		}
	}
	before := identityquery.EnumerationUsage()
	send(0x13, nil)
	var header [16]byte
	if _, err := io.ReadFull(client, header[:]); err != nil || binary.LittleEndian.Uint32(header[8:]) != 0 {
		t.Fatal(header, err)
	}
	if usage := identityquery.EnumerationUsage(); usage.Leases != before.Leases+1 {
		t.Fatal("cursor not established", usage)
	}
	block.Store(true)
	send(0x11, text("alice"))
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("provider was not entered")
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("peer closure waited for the five-second request timeout")
	}
	if usage := identityquery.EnumerationUsage(); usage != before {
		t.Fatal("disconnect leaked snapshot", usage, before)
	}
}
