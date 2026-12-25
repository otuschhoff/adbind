// Package userdbquery implements a public, read-only systemd userdb provider.
package userdbquery

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	varlinkReaderBufferBytes = 4096
	invalidUserDBID          = ^uint32(0)
)

//nolint:gochecknoglobals // Shared reader pool avoids per-connection bufio.Reader allocations.
var userdbReaderPool = sync.Pool{
	New: func() any { return bufio.NewReaderSize(nil, varlinkReaderBufferBytes) },
}

// Options configures the owned provider service and optional enumeration.
type Options struct {
	RequestCounters *stats.RequestCounters
	Service         string
	Enumeration     bool
}

// Responder implements the owned systemd userdb Varlink provider.
type Responder struct {
	profile protocol.UserDBProfile
	borrow  identityquery.Borrow
	limits  netutil.Limits
	options Options
}

// New constructs a userdb responder with enumeration disabled.
func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
	return NewWithOptions(profileID, borrow, limits, Options{})
}

// NewWithOptions constructs a userdb responder with the requested provider options.
func NewWithOptions(profileID string, borrow identityquery.Borrow, limits netutil.Limits, options Options) (*Responder, error) {
	profile, err := protocol.UserDBProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("select userdb responder profile: %w", err)
	}
	if borrow == nil {
		return nil, errors.New("userdb requires a read-only generation provider")
	}
	if options.Service == "" {
		options.Service = protocol.UserDBService
	}
	if !protocol.UserDBValidService(options.Service) {
		return nil, errors.New("userdb requires an owned io.adbind provider service")
	}
	limits, err = netutil.ChildLimits(limits, netutil.Limits{})
	if err != nil {
		return nil, fmt.Errorf("configure userdb responder limits: %w", err)
	}
	if limits.MaxBytes < netutil.UserDBConnectionBytes {
		return nil, errors.New("userdb byte budget is smaller than its connection reservation")
	}
	return &Responder{profile, borrow, limits, options}, nil
}

// ConnectionReservation returns the fixed byte reservation for one userdb connection.
func (r *Responder) ConnectionReservation() int64 { return netutil.UserDBConnectionBytes }

const (
	methodGetUserRecord           = "GetUserRecord"
	methodGetGroupRecord          = "GetGroupRecord"
	methodGetMemberships          = "GetMemberships"
	methodGetInfo                 = "GetInfo"
	methodGetInterfaceDescription = "GetInterfaceDescription"
	paramInterface                = "interface"
)

// OptionsCapabilities returns Varlink methods enabled by options.
func OptionsCapabilities(profileID string, options Options) ([]string, error) {
	if _, err := protocol.UserDBProfileByID(profileID); err != nil {
		return nil, fmt.Errorf("select userdb capability profile: %w", err)
	}
	if options.Service != "" && !protocol.UserDBValidService(options.Service) {
		return nil, errors.New("userdb capabilities require an owned provider service")
	}
	result := []string{methodGetUserRecord, methodGetGroupRecord, methodGetMemberships, methodGetInfo, methodGetInterfaceDescription}
	if options.Enumeration {
		result = append(result, "EnumerateUsers", "EnumerateGroups", "EnumerateMemberships")
	}
	return result, nil
}

func queryError(code identityquery.Code, text string) error {
	return &identityquery.Error{Code: code, Cause: errors.New(text)}
}

type wireError struct {
	name, parameter, value string
}

func (e *wireError) Error() string { return e.name }

func (e *wireError) Unwrap() error {
	code := identityquery.InvalidRequest
	switch e.name {
	case protocol.UserDBInterface + ".NoRecordFound":
		code = identityquery.NotFound
	case protocol.UserDBInterface + ".ConflictingRecordFound":
		code = identityquery.Ambiguous
	case protocol.UserDBInterface + ".EnumerationNotSupported":
		code = identityquery.Unsupported
	case protocol.UserDBInterface + ".ServiceNotAvailable":
		code = identityquery.Unavailable
	}
	return queryError(code, e.name)
}

func applicationError(name string) error {
	return &wireError{name: protocol.UserDBInterface + "." + name}
}

// emptyVarlinkParams is a shared read-only empty map so Varlink error replies
// without parameters preserve `"parameters":{}` without a per-error allocation.
//
//nolint:gochecknoglobals // Shared immutable empty map for zero-parameter Varlink error replies.
var emptyVarlinkParams = map[string]string{}

func invalidParameter(name string) error {
	return &wireError{name: protocol.UserDBCoreInterface + ".InvalidParameter", parameter: "parameter", value: name}
}

type selectors struct {
	name, group string
	id          *uint32
}

func (r *Responder) selectors(request *protocol.UserDBRequest) (selectors, error) {
	var selected selectors
	var service string
	if raw, ok := request.Parameters["service"]; !ok || json.Unmarshal(raw, &service) != nil || service != r.options.Service {
		return selected, applicationError("BadService")
	}
	keys := make([]string, 0, len(request.Parameters))
	for key := range request.Parameters {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		if key == "service" {
			continue
		}
		if err := r.decodeSelector(request.Method, key, request.Parameters[key], &selected); err != nil {
			return selected, err
		}
	}
	return selected, nil
}

func (r *Responder) decodeSelector(method, key string, raw json.RawMessage, selected *selectors) error {
	const (
		userRecord  = protocol.UserDBInterface + ".GetUserRecord"
		groupRecord = protocol.UserDBInterface + ".GetGroupRecord"
		memberships = protocol.UserDBInterface + ".GetMemberships"
	)
	var target *string
	switch {
	case key == "userName" && (method == userRecord || method == memberships),
		key == "groupName" && method == groupRecord:
		target = &selected.name
	case key == "groupName" && method == memberships:
		target = &selected.group
	case key == "uid" && method == userRecord, key == "gid" && method == groupRecord:
		id, _, err := parseNumericSelector(key, raw, r.profile.NumericNullAsOmitted())
		if err != nil {
			return err
		}
		selected.id = id
		return nil
	default:
		return invalidParameter(key)
	}
	if json.Unmarshal(raw, target) != nil || *target == "" || !protocol.UserDBValidText(*target) {
		return invalidParameter(key)
	}
	return nil
}

func parseNumericSelector(key string, raw json.RawMessage, nullAsOmitted bool) (*uint32, bool, error) {
	isNull := bytes.Equal(raw, []byte("null"))
	if isNull && nullAsOmitted {
		return nil, false, nil
	}
	var id uint32
	if isNull || json.Unmarshal(raw, &id) != nil || id == invalidUserDBID {
		return nil, false, invalidParameter(key)
	}
	return &id, true, nil
}

// Respond validates and processes one decoded userdb Varlink request.
func (r *Responder) Respond(ctx context.Context, request *protocol.UserDBRequest) ([]byte, error) {
	if r == nil || r.borrow == nil {
		return nil, queryError(identityquery.Unavailable, "userdb responder is unavailable")
	}
	if ctx == nil || request == nil {
		return nil, queryError(identityquery.InvalidRequest, "userdb requires request and context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("userdb query canceled: %w", err)
	}
	if request.Method == "" || !protocol.UserDBValidText(request.Method) || request.More && request.Oneway {
		return nil, queryError(identityquery.InvalidRequest, "invalid userdb method or flags")
	}
	if strings.HasPrefix(request.Method, protocol.UserDBCoreInterface+".") {
		return coreReply(request)
	}
	method := strings.TrimPrefix(request.Method, protocol.UserDBInterface+".")
	if !isRecordMethod(request.Method, method) {
		return unknownMethodReply(request.Method)
	}
	selected, err := r.selectors(request)
	if err != nil {
		return errorReply(err)
	}
	return r.respondToSelection(ctx, request.More, method, selected)
}

func (r *Responder) respondToSelection(ctx context.Context, more bool, method string, selected selectors) ([]byte, error) {
	all := selected.name == "" && selected.id == nil && selected.group == ""
	if all && !r.options.Enumeration {
		return errorReply(applicationError("EnumerationNotSupported"))
	}
	partialMembership := method == methodGetMemberships && (selected.name == "" || selected.group == "")
	if !more && (all || partialMembership) {
		return errorReply(&wireError{name: protocol.UserDBCoreInterface + ".ExpectedMore"})
	}
	return r.respondWithRecords(ctx, method, selected)
}

func isRecordMethod(qualified, method string) bool {
	if qualified == method {
		return false
	}
	switch method {
	case methodGetUserRecord, methodGetGroupRecord, methodGetMemberships:
		return true
	default:
		return false
	}
}

func unknownMethodReply(method string) ([]byte, error) {
	if strings.HasPrefix(method, protocol.UserDBInterface+".") {
		return errorReply(&wireError{protocol.UserDBCoreInterface + ".MethodNotFound", "method", method})
	}
	if before := strings.LastIndex(method, "."); before >= 0 {
		method = method[:before]
	}
	return errorReply(&wireError{protocol.UserDBCoreInterface + ".InterfaceNotFound", paramInterface, method})
}

func (r *Responder) respondWithRecords(ctx context.Context, method string, selected selectors) ([]byte, error) {
	var records []json.RawMessage
	var semantic error
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "userdb generation unavailable")
		}
		semantic = service.Atomic(ctx, func(ctx context.Context) error {
			var recordsErr error
			records, recordsErr = r.records(ctx, service, method, selected)
			return recordsErr
		})
		if currentErr := service.CheckCurrent(ctx); currentErr != nil {
			return fmt.Errorf("check userdb query generation: %w", currentErr)
		}
		if semantic != nil && identityquery.CodeOf(semantic) != identityquery.NotFound {
			return fmt.Errorf("resolve userdb records: %w", semantic)
		}
		return nil
	})
	if !called && err == nil {
		err = queryError(identityquery.Unavailable, "userdb provider did not invoke query")
	}
	if canceled := ctx.Err(); canceled != nil {
		return nil, fmt.Errorf("userdb generation borrow canceled: %w", canceled)
	}
	if err != nil {
		if identityquery.CodeOf(err) == identityquery.NotFound {
			err = queryError(identityquery.Unavailable, "userdb generation borrow failed")
		}
		return errorReply(err)
	}
	if semantic != nil {
		return errorReply(semantic)
	}
	if len(records) == 0 {
		return errorReply(applicationError("NoRecordFound"))
	}
	return encodeRecordsReply(records)
}

func encodeRecordsReply(records []json.RawMessage) ([]byte, error) {
	const frameOverhead = 36
	estimated := 0
	for _, record := range records {
		estimated += len(record) + frameOverhead
	}
	reply := make([]byte, 0, min(estimated, protocol.UserDBMaxResponse))
	for i, record := range records {
		frame, err := json.Marshal(struct {
			Parameters json.RawMessage `json:"parameters"`
			Continues  bool            `json:"continues,omitempty"`
		}{record, i != len(records)-1})
		if err != nil {
			return errorReply(queryError(identityquery.InvalidMapping, "invalid userdb projection"))
		}
		if len(frame)+1 > protocol.UserDBMaxResponse-len(reply) {
			return errorReply(queryError(identityquery.TooLarge, "userdb stream exceeds response budget"))
		}
		reply = append(reply, frame...)
		reply = append(reply, 0)
	}
	return reply, nil
}

func errorReply(err error) ([]byte, error) {
	wire, ok := errors.AsType[*wireError](err)
	if !ok {
		name := "ServiceNotAvailable"
		switch identityquery.CodeOf(err) {
		case identityquery.NotFound:
			name = "NoRecordFound"
		case identityquery.Ambiguous:
			name = "ConflictingRecordFound"
		case identityquery.Found, identityquery.Unsupported, identityquery.InvalidRequest,
			identityquery.InvalidMapping, identityquery.Unavailable, identityquery.Busy, identityquery.TooLarge,
			identityquery.Cancelled, identityquery.Deadline, identityquery.Denied, identityquery.EnumerationEnd:
		}
		wire = &wireError{name: protocol.UserDBInterface + "." + name}
	}
	parameters := emptyVarlinkParams
	if wire.parameter != "" {
		parameters = map[string]string{wire.parameter: wire.value}
	}
	reply, marshalErr := json.Marshal(struct {
		Error      string            `json:"error"`
		Parameters map[string]string `json:"parameters"`
	}{wire.name, parameters})
	if marshalErr != nil {
		return nil, errors.Join(err, marshalErr)
	}
	return append(reply, 0), err
}

// Serve owns and processes a framed stream of userdb Varlink requests.
func (r *Responder) Serve(ctx context.Context, conn net.Conn) (serveErr error) {
	if r == nil || r.borrow == nil || ctx == nil || conn == nil {
		return errors.New("userdb requires responder, lifecycle and connection")
	}
	ctx, monitor, err := netutil.QueryConnectionContext(ctx, conn)
	if err != nil {
		return fmt.Errorf("monitor userdb connection: %w", err)
	}
	defer func() { serveErr = errors.Join(serveErr, monitor()) }()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	reader, ok := userdbReaderPool.Get().(*bufio.Reader)
	if !ok || reader == nil {
		reader = bufio.NewReaderSize(conn, varlinkReaderBufferBytes)
	} else {
		reader.Reset(conn)
	}
	defer func() {
		reader.Reset(nil)
		userdbReaderPool.Put(reader)
	}()
	return r.serveStream(ctx, conn, reader)
}

func (r *Responder) serveStream(ctx context.Context, conn net.Conn, reader *bufio.Reader) error {
	for {
		if err := r.setReadDeadline(ctx, conn); err != nil {
			return err
		}
		request, err := r.profile.ReadRequest(reader)
		if err != nil {
			if canceled := ctx.Err(); canceled != nil {
				return fmt.Errorf("read userdb request canceled: %w", canceled)
			}
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("userdb framing: %w", err)
		}
		err = r.serveRequest(ctx, conn, request)
		request.Clear()
		if err != nil {
			return err
		}
	}
}

func (r *Responder) setReadDeadline(ctx context.Context, conn net.Conn) error {
	if err := conn.SetReadDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
		if canceled := ctx.Err(); canceled != nil {
			return fmt.Errorf("set userdb read deadline canceled: %w", canceled)
		}
		return fmt.Errorf("set userdb request read deadline: %w", err)
	}
	return nil
}

func (r *Responder) serveRequest(ctx context.Context, conn net.Conn, request *protocol.UserDBRequest) (serveErr error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, r.limits.RequestTimeout)
	defer cancel()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	reply, queryErr := r.Respond(ctx, request)
	defer func() {
		observed := errors.Join(serveErr, queryErr)
		if identityquery.CodeOf(observed) == identityquery.NotFound {
			observed = nil
		}
		r.options.RequestCounters.ObserveRequest("nss", time.Since(start), observed, observed != nil)
	}()
	if request.Oneway {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("userdb oneway request canceled: %w", err)
		}
		return nil
	}
	if reply == nil {
		return queryErr
	}
	return r.writeReply(ctx, conn, reply)
}

func (r *Responder) writeReply(ctx context.Context, conn net.Conn, reply []byte) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("userdb request canceled before reply: %w", err)
	}
	deadline := time.Now().Add(r.limits.IOTimeout)
	if requestDeadline, ok := ctx.Deadline(); ok && requestDeadline.Before(deadline) {
		deadline = requestDeadline
	}
	if err := conn.SetWriteDeadline(deadline); err != nil {
		return fmt.Errorf("set userdb reply write deadline: %w", err)
	}
	writeErr := writeAll(conn, reply)
	if writeErr == nil {
		return nil
	}
	if canceled := ctx.Err(); canceled != nil {
		return fmt.Errorf("write userdb reply canceled: %w", canceled)
	}
	var timeout net.Error
	if errors.As(writeErr, &timeout) && timeout.Timeout() {
		if requestDeadline, ok := ctx.Deadline(); ok && !time.Now().Before(requestDeadline) {
			return context.DeadlineExceeded
		}
	}
	return fmt.Errorf("userdb response: %w", writeErr)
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
