// Package sssdquery implements bounded public SSSD NSS/idmap queries using the
// shared identity service, without sysdb, backend daemons or mmap cache files.
package sssdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strings"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/internal/nsssession"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// ConnectionBytes reserves the bounded resources for a public SSSD connection.
const (
	ConnectionBytes            int64 = netutil.FramedQueryConnectionBytes
	EnumerationConnectionBytes int64 = netutil.FramedQueryEnumerationConnectionBytes
	maxBodySize                      = protocol.SSSDMaxPacket - protocol.SSSDHeaderSize
	maxNameSize                      = 1024
	sssdUint32Bytes                  = 4
	sssdEmptyCountBytes              = 8
)

//nolint:gochecknoglobals // Shared immutable zero-count absence body for SSSD NSS replies.
var emptySSSDCountBody = [sssdEmptyCountBytes]byte{}

// Linux errno values belong to the frozen wire ABI, not the build host.
const (
	errIO          uint32 = 5
	errAgain       uint32 = 11
	errAccess      uint32 = 13
	errInvalid     uint32 = 22
	errNotSupport  uint32 = 95
	errMessageSize uint32 = 90
	errTimeout     uint32 = 110
	errCancelled   uint32 = 125
)

// Responder serves bounded SSSD NSS and idmap queries against shared identity data.
type Responder struct {
	requestCounters           *stats.RequestCounters
	profile                   protocol.SSSDProfile
	borrow                    identityquery.Borrow
	limits                    netutil.Limits
	enumeration               bool
	netgroups                 bool
	services, hosts, networks bool
	subIDs                    bool
	certificates              bool
}

// Options enables optional SSSD query families on a responder.
type Options struct {
	RequestCounters           *stats.RequestCounters
	Enumeration               bool
	Netgroups                 bool
	Services, Hosts, Networks bool
	SubIDs                    bool
	Certificates              bool
}

// NewWithEnumeration constructs an SSSD responder with enumeration controlled by enabled.
func NewWithEnumeration(profileID string, borrow identityquery.Borrow, limits netutil.Limits, enabled bool) (*Responder, error) {
	return NewWithOptions(profileID, borrow, limits, Options{Enumeration: enabled})
}

// NewWithOptions constructs an SSSD responder with the requested optional query families.
func NewWithOptions(profileID string, borrow identityquery.Borrow, limits netutil.Limits, options Options) (*Responder, error) {
	r, err := New(profileID, borrow, limits)
	if err == nil {
		if profileErr := validateSubIDProfile(profileID, options.SubIDs); profileErr != nil {
			return nil, profileErr
		}
		r.enumeration, r.netgroups = options.Enumeration, options.Netgroups
		r.services, r.hosts, r.networks = options.Services, options.Hosts, options.Networks
		r.subIDs = options.SubIDs
		r.certificates = options.Certificates
		r.requestCounters = options.RequestCounters
		if r.limits.MaxBytes < r.ConnectionReservation() {
			return nil, errors.New("SSSD snapshot byte budget is smaller than its connection reservation")
		}
	}
	return r, err
}

// ConnectionReservation reports the maximum working-memory reservation for one connection.
func (r *Responder) ConnectionReservation() int64 {
	if r == nil {
		return ConnectionBytes
	}
	reservation := ConnectionBytes
	if r.enumeration {
		reservation = EnumerationConnectionBytes
	}
	if r.netgroups {
		reservation += netutil.FramedQueryNetgroupWorkingBytes
	}
	if r.services {
		reservation += netutil.FramedQueryDatabaseWorkingBytes
	}
	if r.hosts {
		reservation += netutil.FramedQueryDatabaseWorkingBytes
	}
	if r.networks {
		reservation += netutil.FramedQueryDatabaseWorkingBytes
	}
	if r.subIDs {
		reservation += netutil.FramedQuerySubIDWorkingBytes
	}
	if r.certificates {
		reservation += netutil.FramedQueryCertificateWorkingBytes
	}
	return reservation
}

// New constructs an SSSD responder with point lookups and idmap queries enabled.
func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
	profile, err := protocol.SSSDProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("load SSSD responder profile: %w", err)
	}
	if borrow == nil {
		return nil, errors.New("SSSD NSS requires a read-only generation provider")
	}
	limits, err = netutil.ChildLimits(limits, netutil.Limits{})
	if err != nil {
		return nil, fmt.Errorf("configure SSSD responder limits: %w", err)
	}
	if limits.MaxBytes < ConnectionBytes {
		return nil, errors.New("SSSD NSS byte budget is smaller than its connection reservation")
	}
	return &Responder{profile: profile, borrow: borrow, limits: limits}, nil
}

// Serve handles an SSSD NSS connection without requiring version negotiation.
func (r *Responder) Serve(ctx context.Context, conn net.Conn) error {
	if r == nil || r.borrow == nil || ctx == nil || conn == nil {
		return errors.New("SSSD NSS requires a responder, lifecycle and connection")
	}
	return nsssession.Serve(ctx, conn, r.limits, nsssession.Protocol[*protocol.SSSDRequest]{ //nolint:wrapcheck // Keep the existing transport error surface.
		Name:            "SSSD NSS",
		Read:            r.profile.ReadRequest,
		RequestCounters: r.requestCounters,
		Respond: func(ctx context.Context, request *protocol.SSSDRequest, enumeration *identityquery.EnumerationSession) ([]byte, nsssession.Exit, error) {
			reply, err := r.respond(ctx, request, enumeration)
			command, _ := r.profile.Command(request.Command)
			if reply != nil && snapshotFailed(command, err) {
				return reply, nsssession.StopUnlessCanceled, err
			}
			return reply, nsssession.Continue, err
		},
	})
}

func queryError(code identityquery.Code, text string) error {
	return &identityquery.Error{Code: code, Cause: errors.New(text)}
}

func statusFor(err error) uint32 {
	switch identityquery.CodeOf(err) {
	case identityquery.Found, identityquery.NotFound, identityquery.EnumerationEnd:
		return 0
	case identityquery.InvalidRequest:
		return errInvalid
	case identityquery.Unsupported:
		return errNotSupport
	case identityquery.Busy:
		return errAgain
	case identityquery.Denied:
		return errAccess
	case identityquery.Deadline:
		return errTimeout
	case identityquery.Cancelled:
		return errCancelled
	case identityquery.TooLarge:
		return errMessageSize
	case identityquery.InvalidMapping, identityquery.Ambiguous, identityquery.Unavailable:
		return errIO
	default:
		return errIO
	}
}

// Respond processes one decoded SSSD request without requiring a persistent connection.
func (r *Responder) Respond(ctx context.Context, request *protocol.SSSDRequest) ([]byte, error) {
	return r.respond(ctx, request, nil)
}

func (r *Responder) respond(ctx context.Context, request *protocol.SSSDRequest, enumeration *identityquery.EnumerationSession) ([]byte, error) {
	if r == nil || r.borrow == nil {
		return nil, queryError(identityquery.Unavailable, "SSSD responder is unavailable")
	}
	if request == nil {
		return nil, queryError(identityquery.InvalidRequest, "missing SSSD request")
	}
	body, err := r.handle(ctx, request, enumeration)
	if identityquery.CodeOf(err) == identityquery.NotFound || identityquery.CodeOf(err) == identityquery.EnumerationEnd {
		// Stock NSS and idmap distinguish absence by a successful zero-count
		// body. A header ENOENT instead means NSS_STATUS_UNAVAIL.
		body = emptySSSDCountBody[:]
	} else if err != nil {
		body = nil
	}
	command, _ := r.profile.Command(request.Command)
	_, databaseRequest := databaseKind(command)
	snapshotRequest := command == cmdSetNetGREnt || databaseRequest || enumeration != nil && isEnumeration(command)
	status := statusFor(err)
	if command == cmdGetNameByCert && identityquery.CodeOf(err) == identityquery.Ambiguous {
		status = errExists
	}
	if snapshotRequest && snapshotFailed(command, err) {
		// Default-plugin NSS builds normalize other errors, even socket
		// closure, to EOF. EAGAIN preserves incomplete-enumeration failure
		// on every frozen client; server accounting retains the typed error.
		status, body = errAgain, nil
	}
	response, encodeErr := protocol.MarshalSSSDResponse(request.Command, status, body)
	if encodeErr != nil {
		err = &identityquery.Error{Code: identityquery.TooLarge, Cause: encodeErr}
		status = statusFor(err)
		if snapshotRequest {
			status = errAgain
		}
		response, encodeErr = protocol.MarshalSSSDResponse(request.Command, status, nil)
	}
	return response, errors.Join(err, encodeErr)
}

type lookup struct {
	command  string
	name     string
	id       uint32
	port     uint16
	protocol string
	address  netip.Addr
}

func (r *Responder) parse(request *protocol.SSSDRequest) (lookup, error) {
	command, known := r.profile.Command(request.Command)
	if !known {
		return lookup{}, queryError(identityquery.Unsupported, "unknown SSSD profile command")
	}
	if _, known := databaseKind(command); known {
		return r.parseDatabase(command, request.Body)
	}
	if command == cmdGetSubIDRanges {
		return r.parseSubID(request.Body)
	}
	if command == cmdGetNameByCert || command == cmdGetListByCert {
		return r.parseCertificate(command, request.Body)
	}
	if command == cmdSetNetGREnt && !r.netgroups {
		return lookup{}, queryError(identityquery.Unsupported, "SSSD netgroup provider is disabled")
	}
	command, body, err := parseExtendedFlags(command, request.Body)
	if err != nil {
		return lookup{}, err
	}
	return parseNSSLookup(command, body)
}

func parseExtendedFlags(command string, body []byte) (string, []byte, error) {
	if !strings.HasSuffix(command, "_EX") {
		return command, body, nil
	}
	if len(body) < sssdUint32Bytes {
		return "", nil, queryError(identityquery.InvalidRequest, "missing SSSD extended flags")
	}
	if binary.LittleEndian.Uint32(body[len(body)-sssdUint32Bytes:]) != 0 {
		return "", nil, queryError(identityquery.Unsupported, "SSSD refresh/invalidation flags are not enabled")
	}
	return strings.TrimSuffix(command, "_EX"), body[:len(body)-sssdUint32Bytes], nil
}

func parseNSSLookup(command string, body []byte) (lookup, error) {
	result := lookup{command: command}
	switch command {
	case cmdGetVersion, cmdGetPWUID, cmdGetGRGID, cmdGetSIDByID, cmdGetSIDByUID, cmdGetSIDByGID, cmdGetPWEnt, cmdGetGREnt:
		if len(body) != sssdUint32Bytes {
			return lookup{}, queryError(identityquery.InvalidRequest, "SSSD numeric request must contain one uint32")
		}
		result.id = binary.LittleEndian.Uint32(body)
	case cmdSetPWEnt, cmdEndPWEnt, cmdSetGREnt, cmdEndGREnt:
		if len(body) != 0 {
			return lookup{}, queryError(identityquery.InvalidRequest, "unexpected enumeration control data")
		}
	case cmdGetPWName, cmdGetGRName, cmdInitGR, cmdGetSIDByName, cmdGetNameBySID,
		cmdGetIDBySID, cmdGetOrigByName, cmdGetOrigByUsername, cmdGetOrigByGroupname,
		cmdGetSIDByUsername, cmdGetSIDByGroupname, cmdSetNetGREnt:
		if len(body) < 2 || len(body) > maxNameSize+1 || body[len(body)-1] != 0 ||
			bytes.IndexByte(body[:len(body)-1], 0) >= 0 || !utf8.Valid(body[:len(body)-1]) {
			return lookup{}, queryError(identityquery.InvalidRequest, "SSSD name must be one bounded terminated UTF-8 string")
		}
		result.name = string(body[:len(body)-1])
	default:
		return lookup{}, queryError(identityquery.Unsupported, "SSSD optional and non-NSS responders are not enabled")
	}
	return result, nil
}

func (r *Responder) handle(ctx context.Context, request *protocol.SSSDRequest, enumeration *identityquery.EnumerationSession) ([]byte, error) {
	if ctx == nil {
		return nil, queryError(identityquery.InvalidRequest, "missing SSSD request context")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("SSSD request canceled: %w", err)
	}
	if len(request.Body) > maxBodySize {
		return nil, queryError(identityquery.TooLarge, "SSSD request exceeds packet limit")
	}
	query, err := r.parse(request)
	if err != nil {
		return nil, err
	}
	return r.handleLookup(ctx, query, enumeration)
}

func (r *Responder) handleLookup(ctx context.Context, query lookup, enumeration *identityquery.EnumerationSession) ([]byte, error) {
	switch query.command {
	case cmdGetVersion:
		body := make([]byte, sssdUint32Bytes)
		if query.id == protocol.SSSDNSSVersion {
			binary.LittleEndian.PutUint32(body, protocol.SSSDNSSVersion)
		}
		return body, nil
	case cmdSetNetGREnt:
		return r.netgroup(ctx, query.name)
	case cmdGetSubIDRanges:
		return r.subID(ctx, query.name)
	case cmdGetNameByCert, cmdGetListByCert:
		return r.certificate(ctx, query)
	}
	if _, known := databaseKind(query.command); known {
		return r.database(ctx, query, enumeration)
	}
	if isEnumeration(query.command) {
		return r.enumerate(ctx, query, enumeration)
	}
	var body []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "identity query service is not ready")
		}
		return service.Atomic(ctx, func(ctx context.Context) error {
			var operationErr error
			switch query.command {
			case cmdGetPWName, cmdGetPWUID, cmdGetGRName, cmdGetGRGID, cmdInitGR:
				body, operationErr = posix(ctx, service, query)
			default:
				body, operationErr = idmap(ctx, service, query)
			}
			return operationErr
		})
	})
	if err == nil && !called {
		err = queryError(identityquery.Unavailable, "identity generation borrow did not execute")
	}
	if canceled := ctx.Err(); canceled != nil {
		return body, fmt.Errorf("SSSD lookup canceled: %w", canceled)
	}
	return body, err
}

// Encoder checks each append before allocation, including directory strings and
// member arrays. A too-large record is refused whole, never truncated.
type encoder struct {
	body []byte
	err  error
}

func (e *encoder) append(data []byte) {
	if e.err != nil {
		return
	}
	if len(data) > protocol.SSSDMaxPacket-protocol.SSSDHeaderSize-len(e.body) {
		e.err = queryError(identityquery.TooLarge, "SSSD projection exceeds packet limit")
		return
	}
	e.body = append(e.body, data...)
}

func (e *encoder) word(value uint32) {
	var data [4]byte
	binary.LittleEndian.PutUint32(data[:], value)
	e.append(data[:])
}

func (e *encoder) count(count int) {
	n := int64(count)
	if n < 0 || n > math.MaxUint32 {
		if e.err == nil {
			e.err = queryError(identityquery.TooLarge, "SSSD count exceeds unsigned wire field")
		}
		return
	}
	e.word(uint32(n))
}

func (e *encoder) text(value string) {
	if e.err != nil {
		return
	}
	if !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
		e.err = queryError(identityquery.InvalidMapping, "identity text cannot be represented in an SSSD reply")
		return
	}
	// Avoid converting an unbounded directory value before checking its size.
	if len(value) >= protocol.SSSDMaxPacket-protocol.SSSDHeaderSize-len(e.body) {
		e.err = queryError(identityquery.TooLarge, "SSSD string exceeds packet limit")
		return
	}
	e.append([]byte(value))
	e.append([]byte{0})
}

func qualified(name, domain string) string { return name + "@" + domain }
