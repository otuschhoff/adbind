package ldapclient

import (
	"context"
	"errors"
	"net"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/otuschhoff/adbind/ad/internal/testldap"
)

type closeErrorConn struct {
	net.Conn
	cause error
}

func (connection closeErrorConn) Close() error {
	return errors.Join(connection.Conn.Close(), connection.cause)
}

type closeErrorDialer struct {
	Dialer
	cause error
}

func (dialer closeErrorDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	raw, err := dialer.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return closeErrorConn{raw, dialer.cause}, nil
}

func TestExplicitCloseSurfacesConnectionCleanupFailure(t *testing.T) {
	cause := errors.New("synthetic connection cleanup failure")
	client, _ := fixtureClient(t, func(request *ber.Packet) ([][]byte, error) {
		id, err := testldap.RequestID(request)
		if err != nil {
			return nil, err
		}
		return [][]byte{testldap.Done(id, 0, page(""))}, nil
	}, func(options *Options) {
		options.Dialer = closeErrorDialer{options.Dialer, cause}
	})
	if _, err := client.Search(t.Context(), query()); err != nil {
		t.Fatal(err)
	}
	if err := client.Close(t.Context()); !errors.Is(err, cause) {
		t.Fatal("connection cleanup failure hidden", err)
	}
}
