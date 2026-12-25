// Package sssdssh implements the separate, read-only SSSD SSH responder.
package sssdssh

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/sshkeys"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	cmdGetVersion          = 1
	userKeys               = 0xe1
	hostKeys               = 0xe2
	maxBody                = protocol.SSSDMaxPacket - protocol.SSSDHeaderSize
	sshWordBytes           = 4
	sshReplyHeaderBytes    = 8  // count(uint32) + reserved(uint32)
	sshKeyEntryHeaderBytes = 12 // flags(uint32) + nameLen(uint32) + keyLen(uint32)
	sshFlagAlias           = 1
	sshFlagDomain          = 2
	sshValidFlagsMask      = sshFlagAlias | sshFlagDomain

	sshErrnoNoEnt      uint32 = 2
	sshErrnoIO         uint32 = 5
	sshErrnoAgain      uint32 = 11
	sshErrnoAccess     uint32 = 13
	sshErrnoInvalid    uint32 = 22
	sshErrnoMsgSize    uint32 = 90
	sshErrnoNotSupport uint32 = 95
	sshErrnoTimeout    uint32 = 110
	sshErrnoCancelled  uint32 = 125
)

// Responder serves bounded SSSD SSH key requests from a read-only query generation.
type Responder struct {
	requestCounters *stats.RequestCounters
	profile         protocol.SSSDProfile
	borrow          identityquery.Borrow
	limits          netutil.Limits
}

// New constructs an SSH responder for profileID with the supplied resource limits.
func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
	return NewWithRequestCounters(profileID, borrow, limits, nil)
}

// NewWithRequestCounters records observations in the supplied runtime counter set.
func NewWithRequestCounters(profileID string, borrow identityquery.Borrow, limits netutil.Limits, counters *stats.RequestCounters) (*Responder, error) {
	profile, err := protocol.SSSDProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("select SSH responder profile: %w", err)
	}
	if borrow == nil {
		return nil, errors.New("SSSD SSH requires a read-only query generation")
	}
	limits, err = netutil.ChildLimits(limits, netutil.Limits{})
	if err != nil {
		return nil, fmt.Errorf("configure SSH responder limits: %w", err)
	}
	if limits.MaxBytes < netutil.FramedQuerySSHConnectionBytes {
		return nil, errors.New("SSSD SSH byte budget is smaller than its connection reservation")
	}
	return &Responder{profile: profile, borrow: borrow, limits: limits, requestCounters: counters}, nil
}

// ConnectionReservation returns the bytes reserved for one SSH connection.
func (r *Responder) ConnectionReservation() int64 { return netutil.FramedQuerySSHConnectionBytes }

// Capabilities reports the SSH commands enabled for profileID.
func Capabilities(profileID string, userEnabled, hostEnabled bool) ([]string, error) {
	if _, err := protocol.SSSDProfileByID(profileID); err != nil {
		return nil, fmt.Errorf("select SSH capability profile: %w", err)
	}
	result := []string{"GET_VERSION"}
	if userEnabled {
		result = append(result, "SSH_GET_USER_PUBKEYS")
	}
	if hostEnabled {
		result = append(result, "SSH_GET_HOST_PUBKEYS")
	}
	return result, nil
}

func problem(code identityquery.Code, text string) error {
	return &identityquery.Error{Code: code, Cause: errors.New(text)}
}

func word(n uint32) []byte {
	result := make([]byte, sshWordBytes)
	binary.LittleEndian.PutUint32(result, n)
	return result
}

func sizedText(data []byte, defaultDomain bool) (string, []byte, error) {
	if len(data) < sshWordBytes {
		return "", nil, problem(identityquery.InvalidRequest, "missing SSH text length")
	}
	n := binary.LittleEndian.Uint32(data)
	data = data[sshWordBytes:]
	if n == 0 && defaultDomain {
		return "", data, nil
	}
	if n < 2 || n > sshkeys.MaxName+1 || uint64(n) > uint64(len(data)) {
		return "", nil, problem(identityquery.InvalidRequest, "invalid SSH text length")
	}
	value := data[:int(n)]
	if value[len(value)-1] != 0 || bytes.IndexByte(value[:len(value)-1], 0) != -1 {
		return "", nil, problem(identityquery.InvalidRequest, "invalid SSH text terminator")
	}
	text := string(value[:len(value)-1])
	if !utf8.ValidString(text) || strings.TrimSpace(text) != text || strings.ContainsFunc(text, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", nil, problem(identityquery.InvalidRequest, "invalid SSH text")
	}
	return text, data[int(n):], nil
}

func parse(data []byte, host bool) (string, string, string, error) {
	if len(data) < sshWordBytes {
		return "", "", "", problem(identityquery.InvalidRequest, "missing SSH flags")
	}
	flags := binary.LittleEndian.Uint32(data)
	if flags & ^uint32(sshValidFlagsMask) != 0 || !host && flags&sshFlagAlias != 0 {
		return "", "", "", problem(identityquery.InvalidRequest, "unsupported SSH request flags")
	}
	name, data, err := sizedText(data[sshWordBytes:], false)
	var alias, domain string
	if err == nil && flags&sshFlagAlias != 0 {
		alias, data, err = sizedText(data, false)
	}
	if err == nil && flags&sshFlagDomain != 0 {
		domain, data, err = sizedText(data, true)
	}
	if err == nil && len(data) != 0 {
		err = problem(identityquery.InvalidRequest, "unexpected SSH request tail")
	}
	return name, alias, domain, err
}

func encode(record sshkeys.Record) ([]byte, error) {
	if strings.IndexByte(record.Name, 0) >= 0 {
		return nil, problem(identityquery.InvalidMapping, "SSH record name contains embedded NUL")
	}
	nameSize := len(record.Name)
	if nameSize > maxBody {
		return nil, problem(identityquery.TooLarge, "SSH public keys exceed packet budget")
	}
	size := sshReplyHeaderBytes
	var keyCount uint32
	for _, key := range record.Keys {
		if len(key) > maxBody {
			return nil, problem(identityquery.TooLarge, "SSH public keys exceed packet budget")
		}
		n := sshKeyEntryHeaderBytes + nameSize + 1 + len(key)
		if n > maxBody-size {
			return nil, problem(identityquery.TooLarge, "SSH public keys exceed packet budget")
		}
		size += n
		keyCount++
	}
	data := make([]byte, 0, size)
	data = binary.LittleEndian.AppendUint32(data, keyCount)
	data = binary.LittleEndian.AppendUint32(data, 0)
	for _, key := range record.Keys {
		keySize := len(key)
		if keySize > maxBody {
			return nil, problem(identityquery.TooLarge, "SSH public keys exceed packet budget")
		}
		data = binary.LittleEndian.AppendUint32(data, 0)
		data = binary.LittleEndian.AppendUint32(data, uint32(nameSize)+1)
		data = append(data, record.Name...)
		data = append(data, 0)
		data = binary.LittleEndian.AppendUint32(data, uint32(keySize))
		data = append(data, key...)
	}
	return data, nil
}

func (r *Responder) handle(ctx context.Context, request *protocol.SSSDRequest) ([]byte, error) {
	if r == nil || r.borrow == nil {
		return nil, problem(identityquery.Unavailable, "SSH responder is unavailable")
	}
	if ctx == nil || request == nil {
		return nil, problem(identityquery.InvalidRequest, "SSH request requires context and frame")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("handle SSH request: %w", err)
	}
	if len(request.Body) > maxBody {
		return nil, problem(identityquery.TooLarge, "SSH request exceeds packet budget")
	}
	if request.Command == cmdGetVersion {
		return versionReply(request.Body)
	}
	if request.Command != userKeys && request.Command != hostKeys {
		return nil, problem(identityquery.Unsupported, "command is not available on the SSH endpoint")
	}
	name, alias, domain, err := parse(request.Body, request.Command == hostKeys)
	if err != nil {
		return nil, err
	}
	return r.lookupSSHKeys(ctx, request.Command == userKeys, name, alias, domain)
}

func (r *Responder) lookupSSHKeys(ctx context.Context, user bool, name, alias, domain string) ([]byte, error) {
	var body []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return problem(identityquery.Unavailable, "SSH query generation unavailable")
		}
		var record sshkeys.Record
		var queryErr error
		if user {
			record, queryErr = service.SSHUserKeys(ctx, name, domain)
		} else {
			record, queryErr = service.SSHHostKeys(ctx, name, alias, domain)
		}
		if queryErr != nil {
			return fmt.Errorf("look up SSH keys: %w", queryErr)
		}
		body, queryErr = encode(record)
		return queryErr
	})
	if err != nil {
		return nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("handle SSH request: %w", ctxErr)
	}
	if !called {
		return nil, problem(identityquery.Unavailable, "SSH query generation unavailable")
	}
	return body, nil
}

func versionReply(body []byte) ([]byte, error) {
	if len(body) != sshWordBytes {
		return nil, problem(identityquery.InvalidRequest, "SSH version must be one uint32")
	}
	return word(0), nil
}

func (r *Responder) respond(ctx context.Context, request *protocol.SSSDRequest) ([]byte, error) {
	if request == nil {
		return nil, problem(identityquery.InvalidRequest, "missing SSH request")
	}
	body, err := r.handle(ctx, request)
	status := uint32(0)
	switch identityquery.CodeOf(err) {
	case identityquery.Found:
	case identityquery.NotFound:
		status = sshErrnoNoEnt
	case identityquery.InvalidRequest:
		status = sshErrnoInvalid
	case identityquery.Unsupported:
		status = sshErrnoNotSupport
	case identityquery.Denied:
		status = sshErrnoAccess
	case identityquery.Busy:
		status = sshErrnoAgain
	case identityquery.TooLarge:
		status = sshErrnoMsgSize
	case identityquery.Deadline:
		status = sshErrnoTimeout
	case identityquery.Cancelled:
		status = sshErrnoCancelled
	case identityquery.InvalidMapping, identityquery.Ambiguous, identityquery.Unavailable, identityquery.EnumerationEnd:
		status = sshErrnoIO
	default:
		status = sshErrnoIO
	}
	if status != 0 {
		body = nil
	}
	reply, encodeErr := protocol.MarshalSSSDResponse(request.Command, status, body)
	if encodeErr != nil {
		var fallbackErr error
		reply, fallbackErr = protocol.MarshalSSSDResponse(request.Command, sshErrnoMsgSize, nil)
		encodeErr = errors.Join(encodeErr, fallbackErr)
	}
	return reply, errors.Join(err, encodeErr)
}

// Serve handles framed SSH key requests until the connection or context ends.
func (r *Responder) Serve(ctx context.Context, conn net.Conn) (serveErr error) {
	if r == nil || r.borrow == nil || ctx == nil || conn == nil {
		return errors.New("SSSD SSH requires responder, lifecycle and connection")
	}
	ctx, monitor, err := netutil.QueryConnectionContext(ctx, conn)
	if err != nil {
		return fmt.Errorf("monitor SSH responder connection: %w", err)
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			serveErr = fmt.Errorf("SSSD SSH responder panicked: %v", recovered)
		}
		serveErr = errors.Join(serveErr, monitor())
	}()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	return r.serveRequests(ctx, conn)
}

func (r *Responder) serveRequests(ctx context.Context, conn net.Conn) error {
	for {
		request, err := r.readRequest(ctx, conn)
		if err != nil || request == nil {
			return err
		}
		reply, queryErr := r.respondObserved(ctx, request)
		if reply != nil {
			done, writeErr := r.writeReply(ctx, conn, reply)
			if writeErr != nil || done {
				return writeErr
			}
		}
		if observedRequestError(queryErr) != nil {
			return queryErr
		}
	}
}

func (r *Responder) writeReply(ctx context.Context, conn net.Conn, reply []byte) (bool, error) {
	if err := conn.SetWriteDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
		return true, fmt.Errorf("set SSH reply write deadline: %w", err)
	}
	if err := writeAll(conn, reply); err != nil {
		if ctx.Err() == nil {
			return true, fmt.Errorf("SSSD SSH response: %w", err)
		}
		return true, nil
	}
	return false, nil
}

//nolint:nonamedreturns // Recover responder panics so cleanup and request metrics always run.
func (r *Responder) respondObserved(ctx context.Context, request *protocol.SSSDRequest) (reply []byte, queryErr error) {
	start := time.Now()
	requestCtx, cancel := context.WithTimeout(ctx, r.limits.RequestTimeout)
	defer func() {
		if recovered := recover(); recovered != nil {
			reply = nil
			queryErr = fmt.Errorf("SSSD SSH responder panicked: %v", recovered)
		}
		cancel()
		request.Clear()
		observed := observedRequestError(queryErr)
		r.requestCounters.ObserveRequest("ssh", time.Since(start), observed, observed != nil)
	}()
	return r.respond(requestCtx, request)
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

func (r *Responder) readRequest(ctx context.Context, conn net.Conn) (*protocol.SSSDRequest, error) {
	if err := conn.SetReadDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
		return nil, requestReadError(ctx.Err() != nil, err, false, "set SSH request read deadline")
	}
	request, err := r.profile.ReadRequest(conn)
	if err == nil {
		return request, nil
	}
	return nil, requestReadError(ctx.Err() != nil, err, true, "SSSD SSH framing")
}

func observedRequestError(err error) error {
	if identityquery.CodeOf(err) == identityquery.NotFound {
		return nil
	}
	return err
}

func requestReadError(canceled bool, err error, allowEOF bool, phase string) error {
	if canceled || allowEOF && errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return nil
	}
	return fmt.Errorf("%s: %w", phase, err)
}
