package wins

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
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
	if client == nil {
		return nil, ErrInvalid
	}
	query, err := question(name, typeNB)
	if err != nil {
		return nil, err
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
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("WINS transport canceled: %w", ctxErr)
	}
	if timeout, ok := errors.AsType[net.Error](err); ok && timeout.Timeout() {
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
		return nil, fmt.Errorf("before querying WINS: %w", err)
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
		return nil, networkFailure(ctx, fmt.Errorf("dial WINS server: %w", dialErr))
	}
	if conn == nil {
		return nil, errors.Join(ErrUnavailable, errors.New("WINS dialer returned nil connection"))
	}
	closed := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() { closed <- conn.Close() })
	reply, exchangeErr := exchange(ctx, conn, packet, id, query)
	var closeErr error
	if stop() {
		closeErr = conn.Close()
	} else {
		closeErr = <-closed
	}
	if closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		return nil, errors.Join(exchangeErr, ErrUnavailable, fmt.Errorf("close WINS connection: %w", closeErr))
	}
	return reply, exchangeErr
}

func exchange(ctx context.Context, conn net.Conn, packet []byte, id uint16, query dnsmessage.Question) ([]byte, error) {
	deadline, _ := ctx.Deadline()
	if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
		return nil, networkFailure(ctx, fmt.Errorf("set WINS connection deadline: %w", deadlineErr))
	}
	count, err := conn.Write(packet)
	if err != nil {
		return nil, networkFailure(ctx, fmt.Errorf("write WINS query: %w", err))
	}
	if count != len(packet) {
		return nil, errors.Join(ErrUnavailable, io.ErrShortWrite)
	}
	var buffer [MaxPacket + 1]byte
	count, err = conn.Read(buffer[:])
	if err != nil {
		return nil, networkFailure(ctx, fmt.Errorf("read WINS reply: %w", err))
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("after reading WINS reply: %w", err)
	}
	return response(buffer[:count], id, query)
}
