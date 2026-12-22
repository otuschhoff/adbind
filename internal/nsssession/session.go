// Package nsssession runs the shared stream lifecycle of the native NSS responders.
package nsssession

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// Exit specifies the adapter's decision after any reply has been written.
type Exit uint8

const (
	// Continue reads the next frame after a reply.
	Continue Exit = iota
	// Stop returns the dispatch error after a reply.
	Stop
	// StopUnlessCanceled returns the dispatch error only while the connection is live.
	StopUnlessCanceled
)

// Protocol supplies framing and dispatch. A nil reply always ends the session.
type Protocol[T interface{ Clear() }] struct {
	Name            string
	Read            func(io.Reader) (T, error)
	Respond         func(context.Context, T, *identityquery.EnumerationSession) ([]byte, Exit, error)
	RequestCounters *stats.RequestCounters
}

// Serve runs sequential exchanges on a borrowed connection, applying package
// defaults to any non-positive limits. The caller still owns the normal close;
// lifecycle cancellation interrupts the connection.
func Serve[T interface{ Clear() }](
	ctx context.Context,
	conn net.Conn,
	limits netutil.Limits,
	protocol Protocol[T],
) (serveErr error) {
	if ctx == nil || conn == nil || protocol.Read == nil || protocol.Respond == nil {
		return errors.New("NSS session requires context, connection, reader and responder")
	}
	limits = limits.WithDefaults()
	ctx, stopMonitor, err := netutil.QueryConnectionContext(ctx, conn)
	if err != nil {
		return err //nolint:wrapcheck // Preserve the disconnect monitor's diagnostic.
	}
	defer func() { serveErr = errors.Join(serveErr, stopMonitor()) }()
	stopClose := netutil.CloseOnCancel(ctx, conn)
	defer stopClose()
	var enumeration identityquery.EnumerationSession
	defer enumeration.Close()
	return serveLoop(ctx, conn, limits, protocol, &enumeration)
}

func serveLoop[T interface{ Clear() }](
	ctx context.Context,
	conn net.Conn,
	limits netutil.Limits,
	protocol Protocol[T],
	enumeration *identityquery.EnumerationSession,
) error {
	for {
		if err := conn.SetReadDeadline(time.Now().Add(limits.IOTimeout)); err != nil {
			return liveError(ctx, err)
		}
		request, err := protocol.Read(conn)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return liveError(ctx, fmt.Errorf("%s framing: %w", protocol.Name, err))
		}
		reply, exit, queryErr := protocol.respond(ctx, limits.RequestTimeout, request, enumeration)
		if err := writeReply(conn, limits.IOTimeout, protocol.Name, reply); err != nil {
			return liveError(ctx, err)
		}
		if exit == StopUnlessCanceled {
			return liveError(ctx, queryErr)
		}
		if reply == nil || exit == Stop {
			return queryErr
		}
	}
}

//nolint:nonamedreturns // Recover responder panics so cleanup and request metrics still run.
func (p Protocol[T]) respond(
	ctx context.Context,
	timeout time.Duration,
	request T,
	enumeration *identityquery.EnumerationSession,
) (reply []byte, exit Exit, err error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer func() {
		if recovered := recover(); recovered != nil {
			reply = nil
			exit = Stop
			err = fmt.Errorf("%s responder panicked: %v", p.Name, recovered)
		}
		request.Clear()
		cancel()
		p.observe(start, err)
	}()
	return p.Respond(ctx, request, enumeration)
}

func writeReply(conn net.Conn, timeout time.Duration, name string, reply []byte) error {
	if reply == nil {
		return nil
	}
	if err := conn.SetWriteDeadline(time.Now().Add(timeout)); err != nil {
		return err //nolint:wrapcheck // Deadline failures historically have no framing prefix.
	}
	if err := writeAll(conn, reply); err != nil {
		return fmt.Errorf("%s response: %w", name, err)
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	if len(data) == 0 {
		return nil
	}
	n, err := w.Write(data)
	if err != nil {
		return err //nolint:wrapcheck // Callers wrap writeAll errors with protocol context.
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return nil
}

func liveError(ctx context.Context, err error) error {
	if ctx.Err() == nil {
		return err
	}
	return nil
}

func (p Protocol[T]) observe(start time.Time, err error) {
	if identityquery.CodeOf(err) == identityquery.EnumerationEnd {
		err = nil
	}
	p.RequestCounters.ObserveRequest("nss", time.Since(start), err, err != nil)
}
