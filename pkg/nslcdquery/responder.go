// Package nslcdquery serves bounded, query-only nss-pam-ldapd streams.
package nslcdquery

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// ConnectionBytes reserves the bounded resources for an nslcd query connection.
const (
	ConnectionBytes            = netutil.FramedQueryConnectionBytes
	EnumerationConnectionBytes = netutil.FramedQueryEnumerationConnectionBytes
	nslcdWordBytes             = 4
	maxBodySize                = protocol.NSLCDMaxResponse - protocol.NSLCDHeaderSize - nslcdWordBytes
)

// Options enables optional nslcd enumeration and directory-backed query families.
type Options struct {
	Enumeration, Netgroups, Services, Hosts, Networks bool
	RequestCounters                                   *stats.RequestCounters
}

// Responder serves one bounded nslcd request and response stream.
type Responder struct {
	profile protocol.NSLCDProfile
	borrow  identityquery.Borrow
	limits  netutil.Limits
	options Options
}

// New constructs an nslcd responder with only default point lookups enabled.
func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
	return NewWithOptions(profileID, borrow, limits, Options{})
}

// NewWithOptions constructs an nslcd responder with the requested optional query families.
func NewWithOptions(profileID string, borrow identityquery.Borrow, limits netutil.Limits, options Options) (*Responder, error) {
	profile, err := protocol.NSLCDProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("select nslcd responder profile: %w", err)
	}
	if borrow == nil {
		return nil, errors.New("nslcd requires a read-only generation provider")
	}
	limits, err = netutil.ChildLimits(limits, netutil.Limits{})
	if err != nil {
		return nil, fmt.Errorf("configure nslcd responder limits: %w", err)
	}
	r := &Responder{profile: profile, borrow: borrow, limits: limits, options: options}
	if limits.MaxBytes < r.ConnectionReservation() {
		return nil, errors.New("nslcd byte budget is smaller than its connection reservation")
	}
	return r, nil
}

// ConnectionReservation reports the maximum working-memory reservation for one connection.
func (r *Responder) ConnectionReservation() int64 {
	if r == nil {
		return ConnectionBytes
	}
	reservation := ConnectionBytes
	if r.options.Enumeration {
		reservation = EnumerationConnectionBytes
	}
	if r.options.Netgroups {
		reservation += netutil.FramedQueryNetgroupWorkingBytes
	}
	if r.options.Services {
		reservation += netutil.FramedQueryDatabaseWorkingBytes
	}
	if r.options.Hosts {
		reservation += netutil.FramedQueryDatabaseWorkingBytes
	}
	if r.options.Networks {
		reservation += netutil.FramedQueryDatabaseWorkingBytes
	}
	return reservation
}

func queryError(code identityquery.Code, text string) error {
	return &identityquery.Error{Code: code, Cause: errors.New(text)}
}

func (r *Responder) enabled(command string) bool {
	if strings.HasSuffix(command, "_ALL") && !r.options.Enumeration {
		return false
	}
	switch {
	case strings.HasPrefix(command, "NETGROUP_"):
		return r.options.Netgroups
	case strings.HasPrefix(command, "SERVICE_"):
		return r.options.Services
	case strings.HasPrefix(command, "HOST_"):
		return r.options.Hosts
	case strings.HasPrefix(command, "NETWORK_"):
		return r.options.Networks
	default:
		return true
	}
}

// OptionsCapabilities returns the nslcd commands enabled by options.
func OptionsCapabilities(profileID string, options Options) ([]string, error) {
	profile, err := protocol.NSLCDProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("select nslcd capability profile: %w", err)
	}
	r := Responder{options: options}
	commands := profile.Commands()
	result := make([]string, 0, len(commands))
	for _, command := range commands {
		if r.enabled(command) {
			result = append(result, command)
		}
	}
	return result, nil
}

// Serve owns one complete request and response. Original clients retain this
// stream for enumeration; they do not send another request on it. Panics in
// downstream providers are recovered and returned as errors.
func (r *Responder) Serve(ctx context.Context, conn net.Conn) (serveErr error) {
	if r == nil || r.borrow == nil || ctx == nil || conn == nil {
		return errors.New("nslcd requires a responder, lifecycle and connection")
	}
	ctx, stopMonitor, err := netutil.QueryConnectionContext(ctx, conn)
	if err != nil {
		return fmt.Errorf("monitor nslcd connection: %w", err)
	}
	defer func() { serveErr = errors.Join(serveErr, stopMonitor()) }()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	if deadlineErr := conn.SetReadDeadline(time.Now().Add(r.limits.IOTimeout)); deadlineErr != nil {
		return fmt.Errorf("set nslcd request read deadline: %w", deadlineErr)
	}
	request, err := r.profile.ReadRequest(conn)
	if err != nil {
		if canceled := ctx.Err(); canceled != nil {
			return fmt.Errorf("read nslcd request canceled: %w", canceled)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		return fmt.Errorf("nslcd framing: %w", err)
	}
	defer request.Clear()
	start := time.Now()
	requestCtx, cancel := context.WithTimeout(ctx, r.limits.RequestTimeout)
	defer cancel()
	stopRequest := netutil.CloseOnCancel(requestCtx, conn)
	defer stopRequest()
	defer func() {
		if recovered := recover(); recovered != nil {
			serveErr = fmt.Errorf("nslcd responder panicked: %v", recovered)
		}
		observed := serveErr
		if identityquery.CodeOf(observed) == identityquery.NotFound {
			observed = nil
		}
		r.options.RequestCounters.ObserveRequest("nss", time.Since(start), observed, observed != nil)
	}()
	reply, queryErr := r.Respond(requestCtx, request)
	if reply == nil {
		return queryErr
	}
	return r.writeReply(requestCtx, conn, reply)
}

func (r *Responder) writeReply(requestCtx context.Context, conn net.Conn, reply []byte) error {
	deadline := time.Now().Add(r.limits.IOTimeout)
	if requestDeadline, ok := requestCtx.Deadline(); ok && requestDeadline.Before(deadline) {
		deadline = requestDeadline
	}
	if err := requestCtx.Err(); err != nil {
		return fmt.Errorf("nslcd request canceled before reply: %w", err)
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("set nslcd reply write deadline: %w", err)
	}
	writeErr := writeAll(conn, reply)
	if writeErr == nil {
		return nil
	}
	if canceled := requestCtx.Err(); canceled != nil {
		return fmt.Errorf("write nslcd reply canceled: %w", canceled)
	}
	if timeout, ok := errors.AsType[net.Error](writeErr); ok && timeout.Timeout() {
		if requestDeadline, ok := requestCtx.Deadline(); ok && !time.Now().Before(requestDeadline) {
			return context.DeadlineExceeded
		}
	}
	return fmt.Errorf("nslcd response: %w", writeErr)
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

// Respond processes one validated nslcd request and encodes its complete response.
func (r *Responder) Respond(ctx context.Context, request *protocol.NSLCDRequest) ([]byte, error) {
	if r == nil || r.borrow == nil {
		return nil, queryError(identityquery.Unavailable, "nslcd responder is unavailable")
	}
	if ctx == nil || request == nil {
		return nil, queryError(identityquery.InvalidRequest, "nslcd requires request and context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("nslcd query canceled: %w", err)
	}
	if err := request.Validate(); err != nil {
		return nil, queryError(identityquery.InvalidRequest, err.Error())
	}
	command, known := r.profile.Command(request.Action)
	if !known || !r.enabled(command) {
		return nil, queryError(identityquery.Unsupported, "nslcd action is not enabled for public queries")
	}
	body, absence, err := r.borrowProjection(ctx, command, request)
	if err != nil {
		return nil, err
	}
	if absence != nil {
		body = nil
	}
	reply, encodeErr := encodeReply(request.Action, body)
	if encodeErr != nil {
		return nil, encodeErr
	}
	return reply, absence
}

func (r *Responder) borrowProjection(ctx context.Context, command string, request *protocol.NSLCDRequest) ([]byte, error, error) {
	var body []byte
	var absence error
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "nslcd generation unavailable")
		}
		var err error
		posixLookup := strings.HasPrefix(command, "PASSWD_") || strings.HasPrefix(command, "GROUP_")
		if posixLookup && !strings.HasSuffix(command, "_ALL") {
			err = service.Atomic(ctx, func(ctx context.Context) error {
				var projectionErr error
				body, projectionErr = posix(ctx, service, command, request)
				return projectionErr
			})
		} else {
			body, err = r.projectDatabase(ctx, service, command, request)
		}
		if fenceErr := service.CheckCurrent(ctx); fenceErr != nil {
			return fmt.Errorf("check nslcd query generation: %w", fenceErr)
		}
		if identityquery.CodeOf(err) == identityquery.NotFound {
			// A semantic miss is a successful read: the generation borrow
			// must still execute its final cancellation/publication fence.
			absence = err
			return nil
		}
		return err
	})
	if borrowErr := checkBorrowResult(ctx, called, err); borrowErr != nil {
		return nil, nil, borrowErr
	}
	return body, absence, nil
}

func checkBorrowResult(ctx context.Context, called bool, err error) error {
	if canceled := ctx.Err(); canceled != nil {
		return fmt.Errorf("nslcd generation borrow canceled: %w", canceled)
	}
	if !called && err == nil {
		return queryError(identityquery.Unavailable, "nslcd generation provider did not invoke query")
	}
	if err != nil && identityquery.CodeOf(err) == identityquery.NotFound {
		return &identityquery.Error{Code: identityquery.Unavailable, Cause: err}
	}
	return err
}

func encodeReply(action uint32, body []byte) ([]byte, error) {
	if len(body) > maxBodySize {
		return nil, queryError(identityquery.TooLarge, "nslcd response exceeds stream budget")
	}
	e := encoder{body: make([]byte, 0, protocol.NSLCDHeaderSize+len(body)+nslcdWordBytes)}
	e.word(protocol.NSLCDVersion)
	e.word(action)
	e.append(body)
	e.word(protocol.NSLCDResultEnd)
	if e.err != nil {
		return nil, e.err
	}
	return e.body, nil
}

func (r *Responder) projectDatabase(ctx context.Context, service *identityquery.Service, command string, request *protocol.NSLCDRequest) ([]byte, error) {
	if !strings.HasSuffix(command, "_ALL") {
		return database(ctx, service, command, request)
	}
	body, err := r.enumerate(ctx, service, command)
	if identityquery.CodeOf(err) == identityquery.NotFound {
		err = &identityquery.Error{Code: identityquery.Unavailable, Cause: err}
	}
	return body, err
}

type encoder struct {
	body []byte
	err  error
}

func (e *encoder) append(data []byte) {
	if e.err != nil {
		return
	}
	if len(data) > protocol.NSLCDMaxResponse-len(e.body) {
		e.err = queryError(identityquery.TooLarge, "nslcd response exceeds stream budget")
		return
	}
	e.body = append(e.body, data...)
}

func (e *encoder) appendString(data string) {
	if e.err != nil {
		return
	}
	if len(data) > protocol.NSLCDMaxResponse-len(e.body) {
		e.err = queryError(identityquery.TooLarge, "nslcd response exceeds stream budget")
		return
	}
	e.body = append(e.body, data...)
}

func (e *encoder) word(value uint32) {
	if e.err != nil {
		return
	}
	if nslcdWordBytes > protocol.NSLCDMaxResponse-len(e.body) {
		e.err = queryError(identityquery.TooLarge, "nslcd response exceeds stream budget")
		return
	}
	e.body = binary.BigEndian.AppendUint32(e.body, value)
}

func (e *encoder) count(count int) {
	if e.err != nil {
		return
	}
	n := int64(count)
	if n < 0 || n > math.MaxUint32 {
		e.err = queryError(identityquery.TooLarge, "nslcd count exceeds unsigned wire field")
		return
	}
	e.word(uint32(n))
}

func (e *encoder) text(value string) {
	if e.err != nil {
		return
	}
	if !protocol.NSLCDValidText(value) {
		e.err = queryError(identityquery.InvalidMapping, "invalid nslcd projection text")
		return
	}
	e.count(len(value))
	e.appendString(value)
}

func (e *encoder) texts(values []string) {
	if e.err != nil {
		return
	}
	if len(values) > maxBodySize/nslcdWordBytes {
		e.err = queryError(identityquery.TooLarge, "nslcd string list exceeds stream budget")
		return
	}
	e.count(len(values))
	for _, value := range values {
		e.text(value)
		if e.err != nil {
			return
		}
	}
}
