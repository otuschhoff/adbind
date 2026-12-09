package ldaptransport

import (
	"context"
	"net"

	"github.com/otuschhoff/adbind/ad/observe"
)

type observedHandshake struct {
	net.Conn
	ctx    context.Context
	hooks  observe.Hooks
	server string
}

func handshakeObservation(ctx context.Context, connection net.Conn, hooks observe.Hooks, server string) net.Conn {
	if hooks.Trace == nil {
		return connection
	}
	return &observedHandshake{Conn: connection, ctx: ctx, hooks: hooks, server: server}
}

func handshakeTransport(connection net.Conn) net.Conn {
	if observed, ok := connection.(*observedHandshake); ok {
		return observed.Conn
	}
	return connection
}

func (connection *observedHandshake) startExchange(request string) func(bool, error) {
	_, finish := connection.hooks.StartAttempt(connection.ctx, observe.ExchangeTrace,
		observe.ExchangeEvent{Protocol: schemeLDAP, Request: request, Server: connection.server, Transport: "tcp"})
	peer := ""
	if connection.RemoteAddr() != nil {
		peer = connection.RemoteAddr().String()
	}
	return func(response bool, err error) { finish(peer, response, ObserveError(err)) }
}

func startExchange(connection net.Conn, request string) func(bool, error) {
	if observed, ok := connection.(interface {
		startExchange(string) func(bool, error)
	}); ok {
		return observed.startExchange(request)
	}
	return func(bool, error) {}
}
