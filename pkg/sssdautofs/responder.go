// Package sssdautofs implements the separate read-only SSSD autofs socket.
package sssdautofs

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

	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	setMap  = 0xd1
	getMap  = 0xd2
	getKey  = 0xd3
	endMap  = 0xd4
	maxMaps = 8
	maxBody = protocol.SSSDMaxPacket - protocol.SSSDHeaderSize
)

// Responder serves bounded SSSD autofs requests from a read-only query generation.
type Responder struct {
	requestCounters *stats.RequestCounters
	profile         protocol.SSSDProfile
	borrow          identityquery.Borrow
	limits          netutil.Limits
}

// New constructs an autofs responder for profileID with the supplied resource limits.
func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
	return NewWithRequestCounters(profileID, borrow, limits, nil)
}

// NewWithRequestCounters records observations in the supplied runtime counter set.
func NewWithRequestCounters(profileID string, borrow identityquery.Borrow, limits netutil.Limits, counters *stats.RequestCounters) (*Responder, error) {
	profile, err := protocol.SSSDProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("select autofs responder profile: %w", err)
	}
	if borrow == nil {
		return nil, errors.New("SSSD autofs requires a read-only query generation")
	}
	limits, err = netutil.ChildLimits(limits, netutil.Limits{})
	if err != nil {
		return nil, fmt.Errorf("configure autofs responder limits: %w", err)
	}
	if limits.MaxBytes < netutil.FramedQueryAutofsConnectionBytes {
		return nil, errors.New("SSSD autofs byte budget is smaller than its connection reservation")
	}
	return &Responder{profile: profile, borrow: borrow, limits: limits, requestCounters: counters}, nil
}

// ConnectionReservation returns the bytes reserved for one autofs connection.
func (r *Responder) ConnectionReservation() int64 { return netutil.FramedQueryAutofsConnectionBytes }

// Capabilities reports the SSSD autofs commands supported by profileID.
func Capabilities(profileID string) ([]string, error) {
	if _, err := protocol.SSSDProfileByID(profileID); err != nil {
		return nil, fmt.Errorf("select autofs capability profile: %w", err)
	}
	return []string{"GET_VERSION", "SETAUTOMNTENT", "GETAUTOMNTENT", "GETAUTOMNTBYNAME", "ENDAUTOMNTENT"}, nil
}

type session struct {
	maps map[string]*identityquery.Enumeration
}

func (s *session) close() {
	for _, lease := range s.maps {
		lease.Close()
	}
	s.maps = nil
}

func problem(code identityquery.Code, message string) error {
	return &identityquery.Error{Code: code, Cause: errors.New(message)}
}

const (
	autofsWordBytes        = 4
	autofsPageRangeBytes   = 8
	autofsEmptyReplyBytes  = 8
	autofsKeyHeaderBytes   = 8  // recordSize(uint32) + valueLen(uint32)
	autofsEntryHeaderBytes = 12 // recordSize(uint32) + keyLen(uint32) + infoLen(uint32)
	autofsCmdGetVersion    = 1
	autofsErrnoIO          = 5
	autofsErrnoAgain       = 11
	autofsErrnoAccess      = 13
	autofsErrnoInvalid     = 22
	autofsErrnoMsgSize     = 90
	autofsErrnoNotSupport  = 95
	autofsErrnoTimeout     = 110
	autofsErrnoCancelled   = 125
)

//nolint:gochecknoglobals // Shared immutable zero-count absence body for SSSD autofs replies.
var emptyAutofsReplyBody = [autofsEmptyReplyBytes]byte{}

//nolint:gochecknoglobals // Shared immutable SETAUTOMNTENT success body (count=1, reserved=0).
var setAutofsReplyBody = [autofsEmptyReplyBytes]byte{1, 0, 0, 0, 0, 0, 0, 0}

func word(n uint32) []byte {
	data := make([]byte, autofsWordBytes)
	binary.LittleEndian.PutUint32(data, n)
	return data
}

func name(data []byte, limit int) (string, error) {
	if len(data) < 2 || len(data) > limit+1 || data[len(data)-1] != 0 ||
		bytes.IndexByte(data[:len(data)-1], 0) != -1 {
		return "", problem(identityquery.InvalidRequest, "autofs requires one bounded terminated text value")
	}
	text := string(data[:len(data)-1])
	if !automountmap.ValidText(text, limit, false) {
		return "", problem(identityquery.InvalidRequest, "autofs requires one bounded terminated text value")
	}
	return text, nil
}

func sizedName(data []byte, limit int) (string, []byte, error) {
	if len(data) < autofsWordBytes {
		return "", nil, problem(identityquery.InvalidRequest, "missing autofs string length")
	}
	size := binary.LittleEndian.Uint32(data)
	if uint64(size)+5 > uint64(len(data)) {
		return "", nil, problem(identityquery.InvalidRequest, "autofs string length exceeds request")
	}
	value, err := name(data[autofsWordBytes:5+int(size)], limit)
	return value, data[5+int(size):], err
}

func encodeEntry(entry automountmap.Entry) ([]byte, error) {
	if strings.IndexByte(entry.Key, 0) >= 0 || strings.IndexByte(entry.Information, 0) >= 0 {
		return nil, problem(identityquery.InvalidMapping, "autofs record contains embedded NUL")
	}
	keySize, infoSize := len(entry.Key), len(entry.Information)
	if keySize > maxBody || infoSize > maxBody {
		return nil, problem(identityquery.TooLarge, "autofs record exceeds packet budget")
	}
	size := autofsEntryHeaderBytes + keySize + 1 + infoSize + 1
	if size > maxBody-autofsWordBytes {
		return nil, problem(identityquery.TooLarge, "autofs record exceeds packet budget")
	}
	body := make([]byte, 0, size)
	body = binary.LittleEndian.AppendUint32(body, uint32(size))
	body = binary.LittleEndian.AppendUint32(body, uint32(keySize)+1)
	body = append(body, entry.Key...)
	body = append(body, 0)
	body = binary.LittleEndian.AppendUint32(body, uint32(infoSize)+1)
	body = append(body, entry.Information...)
	return append(body, 0), nil
}

func (s *session) lease(ctx context.Context, service *identityquery.Service, mapname string, reset bool) (*identityquery.Enumeration, error) {
	if s.maps == nil {
		s.maps = make(map[string]*identityquery.Enumeration)
	}
	if previous := s.maps[mapname]; previous != nil {
		if !reset {
			return previous, nil
		}
		previous.Close()
		delete(s.maps, mapname)
	}
	if len(s.maps) >= maxMaps {
		return nil, problem(identityquery.TooLarge, "autofs connection map limit exceeded")
	}
	lease, err := service.EnumerateAutomount(ctx, mapname, encodeEntry)
	if err != nil {
		return nil, fmt.Errorf("open automount map enumeration: %w", err)
	}
	size := lease.AccountedBytes()
	for _, previous := range s.maps {
		size += previous.AccountedBytes()
	}
	if size > identityquery.EnumerationMaxBytes {
		lease.Close()
		return nil, problem(identityquery.TooLarge, "autofs connection snapshot budget exceeded")
	}
	s.maps[mapname] = lease
	return lease, nil
}

func (r *Responder) handle(ctx context.Context, request *protocol.SSSDRequest, state *session) ([]byte, error) {
	if r == nil || r.borrow == nil {
		return nil, problem(identityquery.Unavailable, "autofs responder is unavailable")
	}
	if request == nil || ctx == nil || state == nil {
		return nil, problem(identityquery.InvalidRequest, "autofs request requires context and session")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("handle autofs request: %w", err)
	}
	if len(request.Body) > maxBody {
		return nil, problem(identityquery.TooLarge, "autofs request exceeds packet budget")
	}
	if request.Command == autofsCmdGetVersion {
		return autofsVersion(request.Body)
	}
	if request.Command == endMap {
		if len(request.Body) != 0 {
			return nil, problem(identityquery.InvalidRequest, "autofs END must have no body")
		}
		state.close()
		return nil, nil
	}
	args, err := parseAutofsMapRequest(request)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(args.mapname) != args.mapname {
		return nil, problem(identityquery.InvalidRequest, "autofs map name has surrounding whitespace")
	}
	var body []byte
	called := false
	err = r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		var dispatchErr error
		body, dispatchErr = serveAutofsMapRequest(ctx, service, state, args)
		return dispatchErr
	})
	if err != nil {
		return nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, fmt.Errorf("handle autofs request: %w", ctxErr)
	}
	if !called {
		return nil, problem(identityquery.Unavailable, "autofs query generation is unavailable")
	}
	return body, nil
}

func autofsVersion(body []byte) ([]byte, error) {
	if len(body) != autofsWordBytes {
		return nil, problem(identityquery.InvalidRequest, "autofs version must be one uint32")
	}
	if binary.LittleEndian.Uint32(body) != 1 {
		return word(0), nil
	}
	return word(1), nil
}

type autofsMapRequest struct {
	command      uint32
	mapname, key string
	index, count uint32
}

func parseAutofsMapRequest(request *protocol.SSSDRequest) (autofsMapRequest, error) {
	args := autofsMapRequest{command: request.Command}
	switch request.Command {
	case setMap:
		mapname, err := name(request.Body, automountmap.MaxName)
		args.mapname = mapname
		return args, err
	case getMap, getKey:
		mapname, rest, err := sizedName(request.Body, automountmap.MaxName)
		if err != nil {
			return args, err
		}
		args.mapname = mapname
		if request.Command == getMap {
			args.index, args.count, err = pageRange(rest)
			return args, err
		}
		args.key, rest, err = sizedName(rest, automountmap.MaxKey)
		if err == nil && len(rest) != 0 {
			err = problem(identityquery.InvalidRequest, "unexpected autofs lookup tail")
		}
		return args, err
	default:
		return args, problem(identityquery.Unsupported, "command is not available on the autofs endpoint")
	}
}

func serveAutofsMapRequest(
	ctx context.Context,
	service *identityquery.Service,
	state *session,
	args autofsMapRequest,
) ([]byte, error) {
	if service == nil {
		return nil, problem(identityquery.Unavailable, "autofs query generation is unavailable")
	}
	if args.command == getKey {
		return autofsKeyBody(ctx, service, args.mapname, args.key)
	}
	if args.command == getMap && args.index != 0 && state.maps[args.mapname] == nil {
		return nil, problem(identityquery.Busy, "autofs indexed continuation lost its snapshot; SET/reset required")
	}
	lease, err := state.lease(ctx, service, args.mapname, args.command == setMap)
	if err != nil {
		return nil, err
	}
	if args.command == setMap {
		return setAutofsReplyBody[:], nil
	}
	records, err := lease.PageAt(ctx, service, args.index, args.count, maxBody-autofsWordBytes)
	if err != nil {
		return nil, fmt.Errorf("read automount map page: %w", err)
	}
	count := len(records)
	if count > identityquery.EnumerationMaxRecords {
		return nil, problem(identityquery.TooLarge, "autofs page exceeds record budget")
	}
	total := autofsWordBytes
	for _, record := range records {
		total += len(record.Data)
	}
	body := make([]byte, autofsWordBytes, total)
	binary.LittleEndian.PutUint32(body, uint32(count))
	for _, record := range records {
		body = append(body, record.Data...)
	}
	return body, nil
}

func autofsKeyBody(ctx context.Context, service *identityquery.Service, mapname, key string) ([]byte, error) {
	value, err := service.AutomountByName(ctx, mapname, key)
	if err != nil {
		return nil, fmt.Errorf("look up automount map entry: %w", err)
	}
	if strings.IndexByte(value, 0) >= 0 {
		return nil, problem(identityquery.InvalidMapping, "autofs value contains embedded NUL")
	}
	size := len(value)
	if size > maxBody-autofsKeyHeaderBytes-1 {
		return nil, problem(identityquery.TooLarge, "autofs record exceeds packet budget")
	}
	wireSize := uint32(size) + 1
	body := make([]byte, 0, autofsKeyHeaderBytes+size+1)
	body = binary.LittleEndian.AppendUint32(body, autofsKeyHeaderBytes+wireSize)
	body = binary.LittleEndian.AppendUint32(body, wireSize)
	body = append(body, value...)
	return append(body, 0), nil
}

func pageRange(rest []byte) (uint32, uint32, error) {
	if len(rest) != autofsPageRangeBytes || binary.LittleEndian.Uint32(rest[autofsWordBytes:]) == 0 {
		return 0, 0, problem(identityquery.InvalidRequest, "autofs GET requires index and positive count")
	}
	return binary.LittleEndian.Uint32(rest), binary.LittleEndian.Uint32(rest[autofsWordBytes:]), nil
}

func (r *Responder) respond(ctx context.Context, request *protocol.SSSDRequest, state *session) ([]byte, error) {
	if request == nil {
		return nil, problem(identityquery.InvalidRequest, "missing autofs request")
	}
	body, err := r.handle(ctx, request, state)
	status := uint32(0)
	switch identityquery.CodeOf(err) {
	case identityquery.Found:
	case identityquery.NotFound, identityquery.EnumerationEnd:
		body = emptyAutofsReplyBody[:]
	case identityquery.InvalidRequest:
		status, body = autofsErrnoInvalid, nil
	case identityquery.Unsupported:
		status, body = autofsErrnoNotSupport, nil
	case identityquery.Busy:
		status, body = autofsErrnoAgain, nil
	case identityquery.Denied:
		status, body = autofsErrnoAccess, nil
	case identityquery.TooLarge:
		status, body = autofsErrnoMsgSize, nil
	case identityquery.Deadline:
		status, body = autofsErrnoTimeout, nil
	case identityquery.Cancelled:
		status, body = autofsErrnoCancelled, nil
	case identityquery.InvalidMapping, identityquery.Ambiguous, identityquery.Unavailable:
		status, body = autofsErrnoIO, nil
	default:
		// Legacy autofs translates EHOSTDOWN into ENOENT. EIO preserves
		// unavailable/invalid/incomplete source failures on every client.
		status, body = autofsErrnoIO, nil
	}
	reply, encodeErr := protocol.MarshalSSSDResponse(request.Command, status, body)
	if encodeErr != nil {
		var fallbackErr error
		reply, fallbackErr = protocol.MarshalSSSDResponse(request.Command, autofsErrnoMsgSize, nil)
		encodeErr = errors.Join(encodeErr, fallbackErr)
	}
	return reply, errors.Join(err, encodeErr)
}

// Serve handles framed autofs requests until the connection or context ends.
func (r *Responder) Serve(ctx context.Context, conn net.Conn) (serveErr error) {
	if r == nil || r.borrow == nil || ctx == nil || conn == nil {
		return errors.New("SSSD autofs requires responder, lifecycle and connection")
	}
	ctx, monitor, err := netutil.QueryConnectionContext(ctx, conn)
	if err != nil {
		return fmt.Errorf("monitor autofs connection: %w", err)
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			serveErr = fmt.Errorf("SSSD autofs responder panicked: %v", recovered)
		}
		serveErr = errors.Join(serveErr, monitor())
	}()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	return r.serveRequests(ctx, conn)
}

func (r *Responder) serveRequests(ctx context.Context, conn net.Conn) error {
	state := &session{}
	defer state.close()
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
		r.requestCounters.ObserveRequest("autofs", time.Since(start), observed, observed != nil)
		if err := conn.SetWriteDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
			return fmt.Errorf("set autofs reply write deadline: %w", err)
		}
		if err := writeAll(conn, reply); err != nil {
			if ctx.Err() == nil {
				return fmt.Errorf("SSSD autofs response: %w", err)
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
		return nil, requestReadError(ctx.Err() != nil, err, false, "set autofs request read deadline")
	}
	request, err := r.profile.ReadRequest(conn)
	if err == nil {
		return request, nil
	}
	return nil, requestReadError(ctx.Err() != nil, err, true, "SSSD autofs framing")
}

func observedRequestError(err error) error {
	code := identityquery.CodeOf(err)
	if code == identityquery.NotFound || code == identityquery.EnumerationEnd {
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
