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
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// winsPacketPool reuses 8 KiB UDP receive buffers across concurrent WINS
// queries. Buffers are only returned to the pool after the response payload
// has been decoded into detached addresses or names.
//
//nolint:gochecknoglobals // Shared receive buffer pool avoids 8 KiB heap allocs per WINS query.
var winsPacketPool = sync.Pool{
	New: func() any { return new([MaxPacket + 1]byte) },
}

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
	if client == nil || ctx == nil {
		return nil, ErrInvalid
	}
	query, err := question(name, typeNB)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	err = client.lookup(ctx, client.config.Server, query, func(data []byte) error {
		var decodeErr error
		out, decodeErr = addresses(data)
		return decodeErr
	})
	if err != nil {
		return nil, err
	}
	return out, nil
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
	var out []string
	err = client.lookup(ctx, netip.AddrPortFrom(address, nodeStatusPort), query, func(data []byte) error {
		var decodeErr error
		out, decodeErr = names(data)
		return decodeErr
	})
	if err != nil {
		return nil, err
	}
	return out, nil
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

func (client *Client) lookup(ctx context.Context, target netip.AddrPort, query dnsmessage.Question, decode func([]byte) error) error {
	if ctx == nil || client.dial == nil {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, MaxQueryDuration)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("before querying WINS: %w", err)
	}
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		return errors.Join(ErrUnavailable, err)
	}
	id := binary.BigEndian.Uint16(random[:])
	packet, err := request(id, query)
	if err != nil {
		return errors.Join(ErrInvalid, err)
	}
	conn, dialErr := client.dial(ctx, "udp4", target.String())
	if dialErr != nil {
		return networkFailure(ctx, fmt.Errorf("dial WINS server: %w", dialErr))
	}
	if conn == nil {
		return errors.Join(ErrUnavailable, errors.New("WINS dialer returned nil connection"))
	}
	closed := make(chan error, 1)
	stop := context.AfterFunc(ctx, func() { closed <- conn.Close() })
	exchangeErr := exchange(ctx, conn, packet, id, query, decode)
	var closeErr error
	if stop() {
		closeErr = conn.Close()
	} else {
		closeErr = <-closed
	}
	if closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		return errors.Join(exchangeErr, ErrUnavailable, fmt.Errorf("close WINS connection: %w", closeErr))
	}
	return exchangeErr
}

func exchange(ctx context.Context, conn net.Conn, packet []byte, id uint16, query dnsmessage.Question, decode func([]byte) error) error {
	deadline, _ := ctx.Deadline()
	if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
		return networkFailure(ctx, fmt.Errorf("set WINS connection deadline: %w", deadlineErr))
	}
	count, err := conn.Write(packet)
	if err != nil {
		return networkFailure(ctx, fmt.Errorf("write WINS query: %w", err))
	}
	if count != len(packet) {
		return errors.Join(ErrUnavailable, io.ErrShortWrite)
	}
	buffer, ok := winsPacketPool.Get().(*[MaxPacket + 1]byte)
	if !ok || buffer == nil {
		buffer = new([MaxPacket + 1]byte)
	}
	defer winsPacketPool.Put(buffer)

	count, err = conn.Read(buffer[:])
	if err != nil {
		return networkFailure(ctx, fmt.Errorf("read WINS reply: %w", err))
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("after reading WINS reply: %w", ctxErr)
	}
	payload, err := response(buffer[:count], id, query)
	if err != nil {
		return err
	}
	return decode(payload)
}
