package stracedecode

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	defaultReplayTimeout = 5 * time.Second
	maxReplayTimeout     = time.Minute
	replayHeaderBytes    = 8
	minReplayRequest     = 1824 // Smallest legacy request layout accepted by protocol.ParseRequest.
	maxReplayResponse    = replayHeaderBytes + protocol.NativeWinbindResponseData + protocol.WinbindMaxExtraData
)

type replayOptions struct {
	logger *logging.Logger

	socket         string
	config         string
	timeout        time.Duration
	allowSensitive bool
}

func (options replayOptions) target() (string, error) {
	if options.timeout <= 0 || options.timeout > maxReplayTimeout {
		return "", fmt.Errorf("replay timeout must be positive and at most %s", maxReplayTimeout)
	}
	if (options.socket == "") == (options.config == "") {
		return "", errors.New("live-test requires exactly one explicit --socket or --config; no system-socket fallback")
	}
	socket := options.socket
	if options.config != "" {
		var err error
		socket, err = replayConfigSocket(options.logger, options.config)
		if err != nil {
			return "", err
		}
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || strings.IndexByte(socket, 0) >= 0 {
		return "", errors.New("replay socket must be an explicit canonical absolute filesystem path")
	}
	return socket, nil
}

func replayConfigSocket(appLogger *logging.Logger, path string) (string, error) {
	snapshot, err := netutil.ReadRegularFile(path, protocol.WinbindMaxExtraData)
	if err != nil {
		return "", fmt.Errorf("read replay configuration: %w", err)
	}
	defer clear(snapshot)
	if _, err := config.ParseOfflineConfigPlan(appLogger, snapshot); err != nil {
		// Configuration errors may contain supplied values; do not echo them.
		return "", errors.New("cannot load replay configuration; validate the explicit --config file")
	}
	var explicit struct {
		Socket string `yaml:"socket_path"`
	}
	if err := yaml.Unmarshal(snapshot, &explicit); err != nil {
		return "", errors.New("cannot decode explicit replay socket_path")
	}
	if explicit.Socket == "" {
		return "", errors.New("replay configuration must explicitly set socket_path; defaults are not replay targets")
	}
	return explicit.Socket, nil
}

func readWinbindResponse(conn net.Conn) ([]byte, error) {
	var header [replayHeaderBytes]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil {
		return nil, fmt.Errorf("read replay response header: %w", err)
	}
	length := binary.LittleEndian.Uint32(header[:4])
	if length < replayHeaderBytes || length > maxReplayResponse {
		return nil, fmt.Errorf("invalid replay response length %d (allowed %d..%d)", length, replayHeaderBytes, maxReplayResponse)
	}
	body := make([]byte, int(length))
	copy(body, header[:])
	if _, err := io.ReadFull(conn, body[len(header):]); err != nil {
		return nil, fmt.Errorf("read replay response body: %w", err)
	}
	return body, nil
}

func writeReplayBytes(conn net.Conn, body []byte) error {
	for len(body) > 0 {
		n, err := conn.Write(body)
		if err != nil {
			return fmt.Errorf("write replay request: %w", err)
		}
		if n <= 0 || n > len(body) {
			return io.ErrShortWrite
		}
		body = body[n:]
	}
	return nil
}

func splitReplayRequest(raw []byte) ([]byte, []byte, error) {
	request, err := protocol.ParseRequest(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid replay request: %w", err)
	}
	if request.Length < minReplayRequest || uint64(request.Length) > uint64(len(raw)) {
		return nil, nil, errors.New("replay request requires a complete nonzero declared frame")
	}
	return raw[:request.Length], raw[request.Length:], nil
}

func writeWinbindRequest(conn net.Conn, raw []byte) error {
	frame, sideband, err := splitReplayRequest(raw)
	if err != nil {
		return err
	}
	if err := writeReplayBytes(conn, frame); err != nil {
		return err
	}
	return writeReplayBytes(conn, sideband)
}

func replayExchange(parent context.Context, conn net.Conn, request []byte, timeout time.Duration) (_ []byte, err error) {
	if conn == nil {
		return nil, errors.New("replay exchange requires a connection")
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("start replay exchange: %w", ctxErr)
	}
	deadline, _ := ctx.Deadline()
	if deadlineErr := conn.SetDeadline(deadline); deadlineErr != nil {
		return nil, fmt.Errorf("set replay deadline: %w", deadlineErr)
	}
	stopped := make(chan struct{})
	var closeErr error
	stop := context.AfterFunc(ctx, func() {
		closeErr = conn.Close()
		close(stopped)
	})
	defer func() {
		if !stop() {
			<-stopped
			if closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				err = errors.Join(err, fmt.Errorf("close canceled replay connection: %w", closeErr))
			}
		}
	}()
	var body []byte
	err = writeWinbindRequest(conn, request)
	if err == nil {
		body, err = readWinbindResponse(conn)
	}
	if ctx.Err() != nil {
		return nil, errors.Join(ctx.Err(), err)
	}
	var timed net.Error
	if errors.As(err, &timed) && timed.Timeout() {
		return nil, errors.Join(context.DeadlineExceeded, err)
	}
	return body, err
}
