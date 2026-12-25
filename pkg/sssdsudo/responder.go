// Package sssdsudo implements the separate read-only SSSD sudo socket.
package sssdsudo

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
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/sudorules"
)

const (
	cmdGetVersion        = 1
	sudoProtocolVersion  = 1
	getRules             = 0xc1
	getDefaults          = 0xc2
	maxBody              = protocol.SSSDMaxPacket - protocol.SSSDHeaderSize
	sudoWordBytes        = 4
	sudoMinRequestBytes  = sudoWordBytes + 2 // uid(uint32) + >=1 char + NUL
	sudoAttrHeaderBytes  = sudoWordBytes + 1 // NUL after attr name + valueCount(uint32)
	sudoReplyHeaderBytes = 9                 // errorCode(uint32) + domainNameNUL(1) + ruleCount(uint32)
	invalidSudoUID       = ^uint32(0)

	sudoErrnoNoEnt      uint32 = 2
	sudoErrnoIO         uint32 = 5
	sudoErrnoAgain      uint32 = 11
	sudoErrnoAccess     uint32 = 13
	sudoErrnoInvalid    uint32 = 22
	sudoErrnoMsgSize    uint32 = 90
	sudoErrnoNotSupport uint32 = 95
	sudoErrnoTimeout    uint32 = 110
	sudoErrnoCancelled  uint32 = 125
)

// Responder serves bounded SSSD sudo requests from a read-only query generation.
type Responder struct {
	requestCounters *stats.RequestCounters
	profile         protocol.SSSDProfile
	borrow          identityquery.Borrow
	limits          netutil.Limits
}
type session struct{ negotiated bool }

// New constructs a sudo responder for profileID with the supplied resource limits.
func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
	return NewWithRequestCounters(profileID, borrow, limits, nil)
}

// NewWithRequestCounters records observations in the supplied runtime counter set.
func NewWithRequestCounters(profileID string, borrow identityquery.Borrow, limits netutil.Limits, counters *stats.RequestCounters) (*Responder, error) {
	profile, err := protocol.SSSDProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("select sudo responder profile: %w", err)
	}
	if borrow == nil {
		return nil, errors.New("SSSD sudo requires a read-only query generation")
	}
	limits, err = netutil.ChildLimits(limits, netutil.Limits{})
	if err != nil {
		return nil, fmt.Errorf("configure sudo responder limits: %w", err)
	}
	if limits.MaxBytes < netutil.FramedQuerySudoConnectionBytes {
		return nil, errors.New("SSSD sudo byte budget is smaller than its connection reservation")
	}
	return &Responder{profile: profile, borrow: borrow, limits: limits, requestCounters: counters}, nil
}

// ConnectionReservation returns the bytes reserved for one sudo connection.
func (r *Responder) ConnectionReservation() int64 { return netutil.FramedQuerySudoConnectionBytes }

// Capabilities reports the SSSD sudo commands supported by profileID.
func Capabilities(profileID string) ([]string, error) {
	if _, err := protocol.SSSDProfileByID(profileID); err != nil {
		return nil, fmt.Errorf("select sudo capability profile: %w", err)
	}
	return []string{"GET_VERSION", "SUDO_GET_SUDORULES", "SUDO_GET_DEFAULTS"}, nil
}

func problem(code identityquery.Code, message string) error {
	return &identityquery.Error{Code: code, Cause: errors.New(message)}
}

func word(n uint32) []byte {
	data := make([]byte, sudoWordBytes)
	binary.LittleEndian.PutUint32(data, n)
	return data
}

func parse(data []byte) (string, uint32, error) {
	if len(data) < sudoMinRequestBytes || len(data) > sudoWordBytes+sudorules.MaxName+1 || data[len(data)-1] != 0 || bytes.IndexByte(data[sudoWordBytes:len(data)-1], 0) != -1 {
		return "", 0, problem(identityquery.InvalidRequest, "sudo requires one uint32 UID and a bounded terminated name")
	}
	name := string(data[sudoWordBytes : len(data)-1])
	if !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", 0, problem(identityquery.InvalidRequest, "sudo requires a valid user name")
	}
	uid := binary.LittleEndian.Uint32(data)
	if uid == invalidSudoUID {
		return "", 0, problem(identityquery.InvalidRequest, "sudo invoking UID is invalid")
	}
	return name, uid, nil
}

func ruleSize(record sudorules.Rule, budget int) (int, error) {
	size := sudoWordBytes
	for _, attr := range record.Attributes {
		if strings.IndexByte(attr.Name, 0) >= 0 {
			return 0, problem(identityquery.InvalidMapping, "sudo attribute name contains embedded NUL")
		}
		if len(attr.Name) > budget-size-sudoAttrHeaderBytes {
			return 0, problem(identityquery.TooLarge, "sudo attribute exceeds packet budget")
		}
		size += len(attr.Name) + sudoAttrHeaderBytes
		for _, value := range attr.Values {
			if strings.IndexByte(value, 0) >= 0 {
				return 0, problem(identityquery.InvalidMapping, "sudo attribute value contains embedded NUL")
			}
			if len(value) >= budget-size {
				return 0, problem(identityquery.TooLarge, "sudo values exceed packet budget")
			}
			size += len(value) + 1
		}
	}
	return size, nil
}

func encode(records []sudorules.Rule) ([]byte, error) {
	size := sudoReplyHeaderBytes
	var ruleCount uint32
	for _, record := range records {
		if size > maxBody-sudoWordBytes {
			return nil, problem(identityquery.TooLarge, "sudo response exceeds packet budget")
		}
		n, err := ruleSize(record, maxBody-size)
		if err != nil {
			return nil, err
		}
		size += n
		ruleCount++
	}
	body := make([]byte, 0, size)
	body = binary.LittleEndian.AppendUint32(body, 0)
	body = append(body, 0)
	body = binary.LittleEndian.AppendUint32(body, ruleCount)
	for _, record := range records {
		var err error
		body, err = appendRule(body, record)
		if err != nil {
			return nil, err
		}
	}
	return body, nil
}

func appendRule(body []byte, record sudorules.Rule) ([]byte, error) {
	attributeCount := len(record.Attributes)
	if attributeCount > maxBody/sudoAttrHeaderBytes {
		return nil, problem(identityquery.TooLarge, "sudo attribute exceeds packet budget")
	}
	body = binary.LittleEndian.AppendUint32(body, uint32(attributeCount))
	for _, attr := range record.Attributes {
		valueCount := len(attr.Values)
		if valueCount > maxBody {
			return nil, problem(identityquery.TooLarge, "sudo values exceed packet budget")
		}
		body = append(body, attr.Name...)
		body = append(body, 0)
		body = binary.LittleEndian.AppendUint32(body, uint32(valueCount))
		for _, value := range attr.Values {
			body = append(body, value...)
			body = append(body, 0)
		}
	}
	return body, nil
}

func (r *Responder) handle(ctx context.Context, request *protocol.SSSDRequest, state *session) ([]byte, error) {
	if r == nil || r.borrow == nil {
		return nil, problem(identityquery.Unavailable, "sudo responder is unavailable")
	}
	if ctx == nil || request == nil || state == nil {
		return nil, problem(identityquery.InvalidRequest, "sudo request requires context, frame and session")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("handle sudo request: %w", err)
	}
	if len(request.Body) > maxBody {
		return nil, problem(identityquery.TooLarge, "sudo request exceeds packet budget")
	}
	if request.Command == cmdGetVersion {
		state.negotiated = false
		if len(request.Body) != sudoWordBytes {
			return nil, problem(identityquery.InvalidRequest, "sudo version must be one uint32")
		}
		state.negotiated = binary.LittleEndian.Uint32(request.Body) == sudoProtocolVersion
		return word(sudoProtocolVersion), nil
	}
	if request.Command != getRules && request.Command != getDefaults {
		return nil, problem(identityquery.Unsupported, "command is not available on the sudo endpoint")
	}
	if !state.negotiated {
		return nil, problem(identityquery.InvalidRequest, "sudo version 1 must be negotiated")
	}
	name, uid, err := parse(request.Body)
	if err != nil {
		return nil, err
	}
	return r.lookupSudoRules(ctx, name, uid, request.Command == getDefaults)
}

func (r *Responder) lookupSudoRules(ctx context.Context, name string, uid uint32, defaults bool) ([]byte, error) {
	var body []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return problem(identityquery.Unavailable, "sudo query generation unavailable")
		}
		records, queryErr := service.SudoRules(ctx, name, uid, defaults)
		if queryErr != nil {
			return fmt.Errorf("look up sudo rules: %w", queryErr)
		}
		body, queryErr = encode(records)
		return queryErr
	})
	if err != nil {
		return nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("handle sudo request: %w", ctxErr)
	}
	if !called {
		return nil, problem(identityquery.Unavailable, "sudo query generation unavailable")
	}
	return body, nil
}

func (r *Responder) respond(ctx context.Context, request *protocol.SSSDRequest, state *session) ([]byte, error) {
	if request == nil {
		return nil, problem(identityquery.InvalidRequest, "missing sudo request")
	}
	body, err := r.handle(ctx, request, state)
	status := uint32(0)
	switch identityquery.CodeOf(err) {
	case identityquery.Found:
	case identityquery.NotFound:
		status = sudoErrnoNoEnt
	case identityquery.InvalidRequest:
		status = sudoErrnoInvalid
	case identityquery.Unsupported:
		status = sudoErrnoNotSupport
	case identityquery.Denied:
		status = sudoErrnoAccess
	case identityquery.Busy:
		status = sudoErrnoAgain
	case identityquery.TooLarge:
		status = sudoErrnoMsgSize
	case identityquery.Deadline:
		status = sudoErrnoTimeout
	case identityquery.Cancelled:
		status = sudoErrnoCancelled
	case identityquery.InvalidMapping, identityquery.Ambiguous, identityquery.Unavailable, identityquery.EnumerationEnd:
		status = sudoErrnoIO
	default:
		status = sudoErrnoIO
	}
	if status != 0 {
		body = nil
		if request.Command == getRules || request.Command == getDefaults {
			body = word(status)
			status = 0
		}
	}
	reply, encodeErr := protocol.MarshalSSSDResponse(request.Command, status, body)
	if encodeErr != nil {
		var fallbackErr error
		reply, fallbackErr = protocol.MarshalSSSDResponse(request.Command, 0, word(sudoErrnoMsgSize))
		encodeErr = errors.Join(encodeErr, fallbackErr)
	}
	return reply, errors.Join(err, encodeErr)
}

// Serve handles framed sudo requests until the connection or context ends.
func (r *Responder) Serve(ctx context.Context, conn net.Conn) (serveErr error) {
	if r == nil || r.borrow == nil || ctx == nil || conn == nil {
		return errors.New("SSSD sudo requires responder, lifecycle and connection")
	}
	ctx, monitor, err := netutil.QueryConnectionContext(ctx, conn)
	if err != nil {
		return fmt.Errorf("monitor sudo connection: %w", err)
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			serveErr = fmt.Errorf("SSSD sudo responder panicked: %v", recovered)
		}
		serveErr = errors.Join(serveErr, monitor())
	}()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	return r.serveRequests(ctx, conn)
}

func (r *Responder) serveRequests(ctx context.Context, conn net.Conn) error {
	state := &session{}
	for {
		request, err := r.readRequest(ctx, conn)
		if err != nil || request == nil {
			return err
		}
		start := time.Now()
		requestCtx, cancel := context.WithTimeout(ctx, r.limits.RequestTimeout)
		reply, queryErr := r.respond(requestCtx, request, state)
		cancel()
		request.Clear()
		observed := observedRequestError(queryErr)
		r.requestCounters.ObserveRequest("sudo", time.Since(start), observed, observed != nil)
		if err := conn.SetWriteDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
			return fmt.Errorf("set sudo reply write deadline: %w", err)
		}
		if err := writeAll(conn, reply); err != nil {
			if ctx.Err() == nil {
				return fmt.Errorf("SSSD sudo response: %w", err)
			}
			break
		}
		if observed != nil {
			return queryErr
		}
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

func (r *Responder) readRequest(ctx context.Context, conn net.Conn) (*protocol.SSSDRequest, error) {
	if err := conn.SetReadDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
		return nil, requestReadError(ctx.Err() != nil, err, false, "set sudo request read deadline")
	}
	request, err := r.profile.ReadRequest(conn)
	if err == nil {
		return request, nil
	}
	return nil, requestReadError(ctx.Err() != nil, err, true, "SSSD sudo framing")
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
