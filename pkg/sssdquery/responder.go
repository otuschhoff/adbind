// Package sssdquery implements bounded public SSSD NSS/idmap queries using the
// shared identity service, without sysdb, backend daemons or mmap cache files.
package sssdquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	ConnectionBytes            int64 = netutil.FramedQueryConnectionBytes
	EnumerationConnectionBytes int64 = netutil.FramedQueryEnumerationConnectionBytes
	maxBodySize                      = protocol.SSSDMaxPacket - protocol.SSSDHeaderSize
	maxNameSize                      = 1024
)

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

type Responder struct {
	profile                   protocol.SSSDProfile
	borrow                    identityquery.Borrow
	limits                    netutil.Limits
	enumeration               bool
	netgroups                 bool
	services, hosts, networks bool
	subIDs                    bool
	certificates              bool
}

type Options struct {
	Enumeration               bool
	Netgroups                 bool
	Services, Hosts, Networks bool
	SubIDs                    bool
	Certificates              bool
}

func NewWithEnumeration(profileID string, borrow identityquery.Borrow, limits netutil.Limits, enabled bool) (*Responder, error) {
	return NewWithOptions(profileID, borrow, limits, Options{Enumeration: enabled})
}

func NewWithOptions(profileID string, borrow identityquery.Borrow, limits netutil.Limits, options Options) (*Responder, error) {
	r, err := New(profileID, borrow, limits)
	if err == nil {
		if err := validateSubIDProfile(profileID, options.SubIDs); err != nil {
			return nil, err
		}
		r.enumeration, r.netgroups = options.Enumeration, options.Netgroups
		r.services, r.hosts, r.networks = options.Services, options.Hosts, options.Networks
		r.subIDs = options.SubIDs
		r.certificates = options.Certificates
		if r.limits.MaxBytes < r.ConnectionReservation() {
			return nil, errors.New("SSSD snapshot byte budget is smaller than its connection reservation")
		}
	}
	return r, err
}

func (r *Responder) ConnectionReservation() int64 {
	reservation := ConnectionBytes
	if r.enumeration {
		reservation = EnumerationConnectionBytes
	}
	if r.netgroups {
		reservation += netutil.FramedQueryNetgroupWorkingBytes
	}
	for _, enabled := range []bool{r.services, r.hosts, r.networks} {
		if enabled {
			reservation += netutil.FramedQueryDatabaseWorkingBytes
		}
	}
	if r.subIDs {
		reservation += netutil.FramedQuerySubIDWorkingBytes
	}
	if r.certificates {
		reservation += netutil.FramedQueryCertificateWorkingBytes
	}
	return reservation
}

func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
	profile, err := protocol.SSSDProfileByID(profileID)
	if err != nil {
		return nil, err
	}
	if borrow == nil {
		return nil, errors.New("SSSD NSS requires a read-only generation provider")
	}
	limits, err = netutil.ChildLimits(limits, netutil.Limits{})
	if err != nil {
		return nil, err
	}
	if limits.MaxBytes < ConnectionBytes {
		return nil, errors.New("SSSD NSS byte budget is smaller than its connection reservation")
	}
	return &Responder{profile: profile, borrow: borrow, limits: limits}, nil
}

func (r *Responder) Serve(ctx context.Context, conn net.Conn) (serveErr error) {
	if ctx == nil || conn == nil {
		return errors.New("SSSD NSS requires a lifecycle and connection")
	}
	ctx, stopMonitor, err := netutil.QueryConnectionContext(ctx, conn)
	if err != nil {
		return err
	}
	defer func() { serveErr = errors.Join(serveErr, stopMonitor()) }()
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
	var enumeration identityquery.EnumerationSession
	defer enumeration.Close()
	for {
		if err := conn.SetReadDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		request, err := r.profile.ReadRequest(conn)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("SSSD NSS framing: %w", err)
		}
		start := time.Now()
		requestCtx, cancel := context.WithTimeout(ctx, r.limits.RequestTimeout)
		reply, queryErr := r.respond(requestCtx, request, &enumeration)
		command, _ := r.profile.Command(request.Command)
		enumerationFailed := snapshotFailed(command, queryErr)
		request.Clear()
		cancel()
		observedErr := queryErr
		if identityquery.CodeOf(queryErr) == identityquery.EnumerationEnd {
			observedErr = nil
		}
		stats.ObserveRequest("nss", time.Since(start), observedErr, observedErr != nil)
		if reply == nil {
			return queryErr
		}
		if err := conn.SetWriteDeadline(time.Now().Add(r.limits.IOTimeout)); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if _, err := io.Copy(conn, bytes.NewReader(reply)); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("SSSD NSS response: %w", err)
		}
		if enumerationFailed {
			if ctx.Err() != nil {
				return nil
			}
			return queryErr
		}
	}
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
	default:
		return errIO
	}
}

func (r *Responder) Respond(ctx context.Context, request *protocol.SSSDRequest) ([]byte, error) {
	return r.respond(ctx, request, nil)
}

func (r *Responder) respond(ctx context.Context, request *protocol.SSSDRequest, enumeration *identityquery.EnumerationSession) ([]byte, error) {
	if request == nil {
		return nil, queryError(identityquery.InvalidRequest, "missing SSSD request")
	}
	body, err := r.handle(ctx, request, enumeration)
	if identityquery.CodeOf(err) == identityquery.NotFound || identityquery.CodeOf(err) == identityquery.EnumerationEnd {
		// Stock NSS and idmap distinguish absence by a successful zero-count
		// body. A header ENOENT instead means NSS_STATUS_UNAVAIL.
		body = make([]byte, 8)
	} else if err != nil {
		body = nil
	}
	command, _ := r.profile.Command(request.Command)
	_, databaseRequest := databaseKind(command)
	snapshotRequest := command == "SETNETGRENT" || databaseRequest || enumeration != nil && isEnumeration(command)
	status := statusFor(err)
	if command == "GETNAMEBYCERT" && identityquery.CodeOf(err) == identityquery.Ambiguous {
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
	if command == "GET_SUBID_RANGES" {
		return r.parseSubID(request.Body)
	}
	if command == "GETNAMEBYCERT" || command == "GETLISTBYCERT" {
		return r.parseCertificate(command, request.Body)
	}
	if command == "SETNETGRENT" && !r.netgroups {
		return lookup{}, queryError(identityquery.Unsupported, "SSSD netgroup provider is disabled")
	}
	body := request.Body
	if strings.HasSuffix(command, "_EX") {
		if len(body) < 4 {
			return lookup{}, queryError(identityquery.InvalidRequest, "missing SSSD extended flags")
		}
		if binary.LittleEndian.Uint32(body[len(body)-4:]) != 0 {
			return lookup{}, queryError(identityquery.Unsupported, "SSSD refresh/invalidation flags are not enabled")
		}
		body = body[:len(body)-4]
		command = strings.TrimSuffix(command, "_EX")
	}
	result := lookup{command: command}
	switch command {
	case "GET_VERSION", "GETPWUID", "GETGRGID", "GETSIDBYID", "GETSIDBYUID", "GETSIDBYGID", "GETPWENT", "GETGRENT":
		if len(body) != 4 {
			return lookup{}, queryError(identityquery.InvalidRequest, "SSSD numeric request must contain one uint32")
		}
		result.id = binary.LittleEndian.Uint32(body)
	case "SETPWENT", "ENDPWENT", "SETGRENT", "ENDGRENT":
		if len(body) != 0 {
			return lookup{}, queryError(identityquery.InvalidRequest, "unexpected enumeration control data")
		}
	case "GETPWNAM", "GETGRNAM", "INITGR", "GETSIDBYNAME", "GETNAMEBYSID",
		"GETIDBYSID", "GETORIGBYNAME", "GETORIGBYUSERNAME", "GETORIGBYGROUPNAME",
		"GETSIDBYUSERNAME", "GETSIDBYGROUPNAME", "SETNETGRENT":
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
		return nil, err
	}
	if len(request.Body) > protocol.SSSDMaxPacket-protocol.SSSDHeaderSize {
		return nil, queryError(identityquery.TooLarge, "SSSD request exceeds packet limit")
	}
	query, err := r.parse(request)
	if err != nil {
		return nil, err
	}
	if query.command == "GET_VERSION" {
		body := make([]byte, 4)
		if query.id == protocol.SSSDNSSVersion {
			binary.LittleEndian.PutUint32(body, protocol.SSSDNSSVersion)
		}
		return body, nil
	}
	if query.command == "SETNETGRENT" {
		return r.netgroup(ctx, query.name)
	}
	if query.command == "GET_SUBID_RANGES" {
		return r.subID(ctx, query.name)
	}
	if query.command == "GETNAMEBYCERT" || query.command == "GETLISTBYCERT" {
		return r.certificate(ctx, query)
	}
	if _, known := databaseKind(query.command); known {
		return r.database(ctx, query, enumeration)
	}
	if isEnumeration(query.command) {
		return r.enumerate(ctx, query, enumeration)
	}
	var body []byte
	err = r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		if service == nil {
			return queryError(identityquery.Unavailable, "identity query service is not ready")
		}
		return service.Atomic(ctx, func(ctx context.Context) error {
			var err error
			switch query.command {
			case "GETPWNAM", "GETPWUID", "GETGRNAM", "GETGRGID", "INITGR":
				body, err = posix(ctx, service, query)
			default:
				body, err = idmap(ctx, service, query)
			}
			return err
		})
	})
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
