package kdc

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/otuschhoff/adbind/ad/observe"
	"github.com/otuschhoff/gokrb5/v8/iana/errorcode"
)

type attributedConn struct {
	net.Conn
	remote net.Addr
}

func (conn attributedConn) RemoteAddr() net.Addr { return conn.remote }

func TestRaceExchangeIdentifiesOnlyTheElectedKDC(t *testing.T) {
	reply := protocolReply(t, errorcode.KDC_ERR_PREAUTH_REQUIRED)
	entered := make(chan struct{})
	var peers sync.WaitGroup
	var events []observe.ExchangeEvent
	options := Options{Hooks: observe.Hooks{Exchange: func(_ context.Context, event observe.ExchangeEvent) {
		events = append(events, event)
	}}, DialContext: func(ctx context.Context, network, server string) (net.Conn, error) {
		if server == "failed.example.test:88" {
			return nil, errors.New("synthetic failed KDC")
		}
		left, right := net.Pipe()
		peers.Go(func() {
			defer closeTest(t, right)
			if server == "slow.example.test:88" {
				close(entered)
				<-ctx.Done()
				return
			}
			<-entered
			if _, err := ReadFrame(right); err == nil {
				_ = WriteFrame(right, reply)
			}
		})
		return attributedConn{Conn: left, remote: &net.TCPAddr{IP: net.ParseIP("192.0.2.2"), Port: 88}}, nil
	}}
	body, _, _, err := Race(t.Context(), []byte{1},
		[]string{"failed.example.test:88", "slow.example.test:88", "winner.example.test:88"},
		"EXAMPLE.TEST", "AS-REQ", "tcp", options)
	peers.Wait()
	if err != nil || !bytes.Equal(body, reply) {
		t.Fatal("race did not return the KDC response", err)
	}
	if len(events) != 1 || events[0].Server != "winner.example.test:88" || events[0].Address != "192.0.2.2:88" ||
		events[0].Transport != "tcp" || events[0].Outcome != observe.Success {
		t.Fatal("failed or canceled loser was reported as the KDC responder", events)
	}
}
