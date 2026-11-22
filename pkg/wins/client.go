package wins

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Resolver performs bounded NetBIOS name-service lookups.
type Resolver interface {
	LookupName(context.Context, string) ([]netip.Addr, error)
	LookupAddress(context.Context, netip.Addr) ([]string, error)
}

// Client owns validated configuration and the transport used for WINS requests.
type Client struct {
	config Config
	dial   func(context.Context, string, string) (net.Conn, error)
}

// New validates and owns a defensive copy of WINS client configuration.
func New(config Config) (*Client, error) {
	if err := ValidateConfig(config); err != nil {
		return nil, err
	}
	config.AllowedReverseNetworks = slices.Clone(config.AllowedReverseNetworks)
	return &Client{config: config, dial: new(net.Dialer).DialContext}, nil
}

// LookupName resolves a NetBIOS name through the configured WINS server.
func (client *Client) LookupName(ctx context.Context, name string) ([]netip.Addr, error) {
	query, err := question(name, typeNB)
	if err != nil {
		return nil, err
	}
	if client == nil {
		return nil, ErrInvalid
	}
	data, err := client.lookup(ctx, client.config.Server, query)
	if err != nil {
		return nil, err
	}
	return addresses(data)
}

// LookupAddress resolves names from an explicitly permitted unicast IPv4 target.
func (client *Client) LookupAddress(ctx context.Context, address netip.Addr) ([]string, error) {
	if client == nil || ctx == nil || !address.Is4() || !unicast(address) {
		return nil, ErrInvalid
	}
	if !permits(client.config.AllowedReverseNetworks, address) {
		return nil, ErrDenied
	}
	query, err := question("", typeNBSTAT)
	if err != nil {
		return nil, err
	}
	data, err := client.lookup(ctx, netip.AddrPortFrom(address, nodeStatusPort), query)
	if err != nil {
		return nil, err
	}
	return names(data)
}

func networkFailure(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			return context.DeadlineExceeded
		}
	}
	return errors.Join(ErrUnavailable, err)
}

func (client *Client) lookup(ctx context.Context, target netip.AddrPort, query dnsmessage.Question) ([]byte, error) {
	if ctx == nil || client.dial == nil {
		return nil, ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, MaxQueryDuration)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	id := binary.BigEndian.Uint16(random[:])
	packet, err := request(id, query)
	if err != nil {
		return nil, errors.Join(ErrInvalid, err)
	}
	conn, dialErr := client.dial(ctx, "udp4", target.String())
	if dialErr != nil {
		return nil, networkFailure(ctx, dialErr)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
		return nil, networkFailure(ctx, deadlineErr)
	}
	count, err := conn.Write(packet)
	if err != nil {
		return nil, networkFailure(ctx, err)
	}
	if count != len(packet) {
		return nil, errors.Join(ErrUnavailable, io.ErrShortWrite)
	}
	var buffer [MaxPacket + 1]byte
	count, err = conn.Read(buffer[:])
	if err != nil {
		return nil, networkFailure(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return response(buffer[:count], id, query)
}
