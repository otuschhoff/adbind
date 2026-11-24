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
	profile protocol.SSSDProfile
	borrow  identityquery.Borrow
	limits  netutil.Limits
}

// New constructs an autofs responder for profileID with the supplied resource limits.
func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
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
	return &Responder{profile: profile, borrow: borrow, limits: limits}, nil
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

func word(n uint32) []byte {
	data := make([]byte, 4)
	binary.LittleEndian.PutUint32(data, n)
	return data
}

func name(data []byte, limit int) (string, error) {
	if len(data) < 2 || len(data) > limit+1 || data[len(data)-1] != 0 ||
		bytes.IndexByte(data[:len(data)-1], 0) != -1 || !automountmap.ValidText(string(data[:len(data)-1]), limit, false) {
		return "", problem(identityquery.InvalidRequest, "autofs requires one bounded terminated text value")
	}
	return string(data[:len(data)-1]), nil
}

func sizedName(data []byte, limit int) (string, []byte, error) {
	if len(data) < 4 {
		return "", nil, problem(identityquery.InvalidRequest, "missing autofs string length")
	}
	size := binary.LittleEndian.Uint32(data)
	if uint64(size)+5 > uint64(len(data)) {
		return "", nil, problem(identityquery.InvalidRequest, "autofs string length exceeds request")
	}
	value, err := name(data[4:5+int(size)], limit)
	return value, data[5+int(size):], err
}

func encodeEntry(entry automountmap.Entry) ([]byte, error) {
	keySize, infoSize := len(entry.Key), len(entry.Information)
	if keySize > maxBody || infoSize > maxBody {
		return nil, problem(identityquery.TooLarge, "autofs record exceeds packet budget")
	}
	size := 12 + keySize + 1 + infoSize + 1
	if size > maxBody-4 {
		return nil, problem(identityquery.TooLarge, "autofs record exceeds packet budget")
	}
	body := make([]byte, 0, size)
	body = append(body, word(uint32(size))...)
	body = append(body, word(uint32(keySize)+1)...)
	body = append(body, entry.Key...)
	body = append(body, 0)
	body = append(body, word(uint32(infoSize)+1)...)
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
	if request == nil || ctx == nil || state == nil {
		return nil, problem(identityquery.InvalidRequest, "autofs request requires context and session")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(request.Body) > maxBody {
		return nil, problem(identityquery.TooLarge, "autofs request exceeds packet budget")
	}
	if request.Command == 1 {
		if len(request.Body) != 4 {
			return nil, problem(identityquery.InvalidRequest, "autofs version must be one uint32")
		}
		if binary.LittleEndian.Uint32(request.Body) != 1 {
			return word(0), nil
		}
		return word(1), nil
	}
	if request.Command == endMap {
		if len(request.Body) != 0 {
			return nil, problem(identityquery.InvalidRequest, "autofs END must have no body")
		}
		state.close()
		return nil, nil
	}
	var mapname, key string
	var index, count uint32
	var err error
	switch request.Command {
	case setMap:
		mapname, err = name(request.Body, automountmap.MaxName)
	case getMap, getKey:
		var rest []byte
		mapname, rest, err = sizedName(request.Body, automountmap.MaxName)
		switch {
		case err != nil:
		case request.Command == getMap:
			index, count, err = pageRange(rest)
		default:
			key, rest, err = sizedName(rest, automountmap.MaxKey)
			if err == nil && len(rest) != 0 {
				err = problem(identityquery.InvalidRequest, "unexpected autofs lookup tail")
			}
		}
	default:
		return nil, problem(identityquery.Unsupported, "command is not available on the autofs endpoint")
	}
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(mapname) != mapname {
		return nil, problem(identityquery.InvalidRequest, "autofs map name has surrounding whitespace")
	}
	var body []byte
	err = r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		if service == nil {
			return problem(identityquery.Unavailable, "autofs query generation is unavailable")
		}
		if request.Command == getKey {
			value, lookupErr := service.AutomountByName(ctx, mapname, key)
			if lookupErr != nil {
				return fmt.Errorf("look up automount map entry: %w", lookupErr)
			}
			size := len(value)
			if size > maxBody-9 {
				return problem(identityquery.TooLarge, "autofs record exceeds packet budget")
			}
			wireSize := uint32(size) + 1
			body = append(word(8+wireSize), word(wireSize)...)
			body = append(body, value...)
			body = append(body, 0)
			return nil
		}
		if request.Command == getMap && index != 0 && state.maps[mapname] == nil {
			return problem(identityquery.Busy, "autofs indexed continuation lost its snapshot; SET/reset required")
		}
		lease, leaseErr := state.lease(ctx, service, mapname, request.Command == setMap)
		if leaseErr != nil {
			return leaseErr
		}
		if request.Command == setMap {
			body = append(word(1), word(0)...)
			return nil
		}
		records, pageErr := lease.PageAt(ctx, service, index, count, maxBody-4)
		if pageErr != nil {
			return fmt.Errorf("read automount map page: %w", pageErr)
		}
		count := len(records)
		if count > identityquery.EnumerationMaxRecords {
			return problem(identityquery.TooLarge, "autofs page exceeds record budget")
		}
		body = word(uint32(count))
		for _, record := range records {
			body = append(body, record.Data...)
		}
		return nil
	})
	return body, err
}

func pageRange(rest []byte) (uint32, uint32, error) {
	if len(rest) != 8 || binary.LittleEndian.Uint32(rest[4:]) == 0 {
		return 0, 0, problem(identityquery.InvalidRequest, "autofs GET requires index and positive count")
	}
	return binary.LittleEndian.Uint32(rest), binary.LittleEndian.Uint32(rest[4:]), nil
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
		body = make([]byte, 8)
	case identityquery.InvalidRequest:
		status, body = 22, nil
	case identityquery.Unsupported:
		status, body = 95, nil
	case identityquery.Busy:
		status, body = 11, nil
	case identityquery.Denied:
		status, body = 13, nil
	case identityquery.TooLarge:
		status, body = 90, nil
	case identityquery.Deadline:
		status, body = 110, nil
	case identityquery.Cancelled:
		status, body = 125, nil
	case identityquery.InvalidMapping, identityquery.Ambiguous, identityquery.Unavailable:
		status, body = 5, nil
	default:
		// Legacy autofs translates EHOSTDOWN into ENOENT. EIO preserves
		// unavailable/invalid/incomplete source failures on every client.
		status, body = 5, nil
	}
	reply, encodeErr := protocol.MarshalSSSDResponse(request.Command, status, body)
	if encodeErr != nil {
		var fallbackErr error
		reply, fallbackErr = protocol.MarshalSSSDResponse(request.Command, 90, nil)
		encodeErr = errors.Join(encodeErr, fallbackErr)
	}
	return reply, errors.Join(err, encodeErr)
}

// Serve handles framed autofs requests until the connection or context ends.
func (r *Responder) Serve(ctx context.Context, conn net.Conn) (serveErr error) {
	if ctx == nil || conn == nil {
		return errors.New("SSSD autofs requires lifecycle and connection")
	}
	ctx, monitor, err := netutil.QueryConnectionContext(ctx, conn)
	if err != nil {
		return fmt.Errorf("monitor autofs connection: %w", err)
	}
	defer func() { serveErr = errors.Join(serveErr, monitor()) }()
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
		stats.ObserveRequest("autofs", time.Since(start), observed, observed != nil)
		if err := conn.SetWriteDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
			return fmt.Errorf("set autofs reply write deadline: %w", err)
		}
		if _, err := io.Copy(conn, bytes.NewReader(reply)); err != nil {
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
