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
	"strings"
	"time"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
)

const (
	ConnectionBytes int64 = 2 << 20
	maxBodySize           = protocol.SSSDMaxPacket - protocol.SSSDHeaderSize
	maxNameSize           = 1024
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
	profile protocol.SSSDProfile
	borrow  identityquery.Borrow
	limits  netutil.Limits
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

func (r *Responder) Serve(ctx context.Context, conn net.Conn) error {
	if ctx == nil || conn == nil {
		return errors.New("SSSD NSS requires a lifecycle and connection")
	}
	stop := netutil.CloseOnCancel(ctx, conn)
	defer stop()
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
		reply, queryErr := r.Respond(requestCtx, request)
		request.Clear()
		cancel()
		stats.ObserveRequest("nss", time.Since(start), queryErr, queryErr != nil)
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
	}
}

func queryError(code identityquery.Code, text string) error {
	return &identityquery.Error{Code: code, Cause: errors.New(text)}
}

func statusFor(err error) uint32 {
	switch identityquery.CodeOf(err) {
	case identityquery.Found, identityquery.NotFound:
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
	if request == nil {
		return nil, queryError(identityquery.InvalidRequest, "missing SSSD request")
	}
	body, err := r.handle(ctx, request)
	if identityquery.CodeOf(err) == identityquery.NotFound {
		// Stock NSS and idmap distinguish absence by a successful zero-count
		// body. A header ENOENT instead means NSS_STATUS_UNAVAIL.
		body = make([]byte, 8)
	} else if err != nil {
		body = nil
	}
	response, encodeErr := protocol.MarshalSSSDResponse(request.Command, statusFor(err), body)
	if encodeErr != nil {
		err = &identityquery.Error{Code: identityquery.TooLarge, Cause: encodeErr}
		response, encodeErr = protocol.MarshalSSSDResponse(request.Command, statusFor(err), nil)
	}
	return response, errors.Join(err, encodeErr)
}

type lookup struct {
	command string
	name    string
	id      uint32
}

func (r *Responder) parse(request *protocol.SSSDRequest) (lookup, error) {
	command, known := r.profile.Command(request.Command)
	if !known {
		return lookup{}, queryError(identityquery.Unsupported, "unknown SSSD profile command")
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
	case "GET_VERSION", "GETPWUID", "GETGRGID", "GETSIDBYID", "GETSIDBYUID", "GETSIDBYGID":
		if len(body) != 4 {
			return lookup{}, queryError(identityquery.InvalidRequest, "SSSD numeric request must contain one uint32")
		}
		result.id = binary.LittleEndian.Uint32(body)
	case "GETPWNAM", "GETGRNAM", "INITGR", "GETSIDBYNAME", "GETNAMEBYSID",
		"GETIDBYSID", "GETORIGBYNAME", "GETORIGBYUSERNAME", "GETORIGBYGROUPNAME",
		"GETSIDBYUSERNAME", "GETSIDBYGROUPNAME":
		if len(body) < 2 || len(body) > maxNameSize+1 || body[len(body)-1] != 0 ||
			bytes.IndexByte(body[:len(body)-1], 0) >= 0 || !utf8.Valid(body[:len(body)-1]) {
			return lookup{}, queryError(identityquery.InvalidRequest, "SSSD name must be one bounded terminated UTF-8 string")
		}
		result.name = string(body[:len(body)-1])
	default:
		return lookup{}, queryError(identityquery.Unsupported, "SSSD enumeration, optional and non-NSS responders are not enabled")
	}
	return result, nil
}

func (r *Responder) handle(ctx context.Context, request *protocol.SSSDRequest) ([]byte, error) {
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
