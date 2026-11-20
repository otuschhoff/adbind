package main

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
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	defaultReplayTimeout = 5 * time.Second
	maxReplayTimeout     = time.Minute
	replayHeaderBytes    = 8
	minReplayRequest     = 1824 // Smallest legacy request layout accepted by protocol.ParseRequest.
	maxReplayResponse    = replayHeaderBytes + protocol.NativeWinbindResponseData + protocol.WINBINDD_MAX_EXTRA_DATA
)

type replayOptions struct {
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
		snapshot, err := netutil.ReadRegularFile(options.config, protocol.WINBINDD_MAX_EXTRA_DATA)
		if err != nil {
			return "", fmt.Errorf("read replay configuration: %w", err)
		}
		defer clear(snapshot)
		_, err = config.ParseOfflineConfigPlan(snapshot)
		if err != nil {
			// Configuration errors may contain supplied values; do not echo them.
			return "", errors.New("cannot load replay configuration; validate the explicit --config file")
		}
		var explicit struct {
			Socket string `yaml:"socket_path"`
		}
		if err := yaml.Unmarshal(snapshot, &explicit); err != nil {
			return "", errors.New("cannot decode explicit replay socket_path")
		}
		socket = explicit.Socket
		if socket == "" {
			return "", errors.New("replay configuration must explicitly set socket_path; defaults are not replay targets")
		}
	}
	if !filepath.IsAbs(socket) || filepath.Clean(socket) != socket || strings.IndexByte(socket, 0) >= 0 {
		return "", errors.New("replay socket must be an explicit canonical absolute filesystem path")
	}
	return socket, nil
}

func readWinbindResponse(conn net.Conn) ([]byte, error) {
	header := make([]byte, replayHeaderBytes)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := binary.LittleEndian.Uint32(header[:4])
	if length < replayHeaderBytes || length > maxReplayResponse {
		return nil, fmt.Errorf("invalid replay response length %d (allowed %d..%d)", length, replayHeaderBytes, maxReplayResponse)
	}
	body := make([]byte, int(length))
	copy(body, header)
	if _, err := io.ReadFull(conn, body[len(header):]); err != nil {
		return nil, err
	}
	return body, nil
}

func writeReplayBytes(conn net.Conn, body []byte) error {
	for len(body) > 0 {
		n, err := conn.Write(body)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(body) {
			return io.ErrShortWrite
		}
		body = body[n:]
	}
	return nil
}

func validateReplayRequest(raw []byte) (int, error) {
	request, err := protocol.ParseRequest(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid replay request: %w", err)
	}
	if request.Length < minReplayRequest || uint64(request.Length) > uint64(len(raw)) {
		return 0, errors.New("replay request requires a complete nonzero declared frame")
	}
	return int(request.Length), nil
}

func writeWinbindRequest(conn net.Conn, raw []byte) error {
	length, err := validateReplayRequest(raw)
	if err != nil {
		return err
	}
	if err := writeReplayBytes(conn, raw[:length]); err != nil {
		return err
	}
	return writeReplayBytes(conn, raw[length:])
}

func replayExchange(parent context.Context, conn net.Conn, request []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, fmt.Errorf("set replay deadline: %w", err)
	}
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		close(stopped)
	})
	defer func() {
		if !stop() {
			<-stopped
		}
	}()
	var body []byte
	err := writeWinbindRequest(conn, request)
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
