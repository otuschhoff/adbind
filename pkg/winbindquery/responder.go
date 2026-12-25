// Package winbindquery implements public, source-profiled winbind identity
// queries without the legacy replay codec or authentication dispatch.
package winbindquery

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"strings"
	"unicode/utf8"

	"github.com/otuschhoff/adbind/internal/nsssession"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/adbind/pkg/wins"
)

// ConnectionBytes reserves the bounded frames plus typed projection/encoding
// scratch before the lifecycle owner starts a connection worker.
const (
	ConnectionBytes            int64 = netutil.FramedQueryConnectionBytes
	EnumerationConnectionBytes int64 = netutil.FramedQueryEnumerationConnectionBytes
)

const (
	fstringSize              = 256
	fromNSS                  = 0x20000
	wbFlagRecursiveBootstrap = 0x800
	winbindWordBytes         = 4

	// Samba winbind_struct_protocol.h struct winbindd_pw layout (1,288 bytes).
	winbindPWNameOffset   = 0
	winbindPWPasswdOffset = 256
	winbindPWUIDOffset    = 512
	winbindPWGIDOffset    = 516
	winbindPWGecosOffset  = 520
	winbindPWDirOffset    = 776
	winbindPWShellOffset  = 1032
	winbindPWRecordSize   = 1288

	// Samba winbind_struct_protocol.h struct winbindd_gr layout (524 bytes).
	winbindGRNameOffset       = 0
	winbindGRPasswdOffset     = 256
	winbindGRGIDOffset        = 512
	winbindGRNumMembersOffset = 516
	winbindGRMemOffset        = 520
	winbindGRRecordSize       = 524
)

// Responder serves public native-winbind queries from a source-profiled identity service.
type Responder struct {
	requestCounters *stats.RequestCounters
	profile         protocol.NativeWinbindProfile
	borrow          identityquery.Borrow
	limits          netutil.Limits
	enumeration     bool
	wins            wins.Resolver
}

// Options enables native enumeration and a WINS resolver.
type Options struct {
	RequestCounters *stats.RequestCounters
	Enumeration     bool
	WINS            wins.Resolver
}

// NewWithOptions constructs a native-winbind responder with optional enumeration and WINS.
func NewWithOptions(profileID string, borrow identityquery.Borrow, limits netutil.Limits, options Options) (*Responder, error) {
	r, err := NewWithEnumeration(profileID, borrow, limits, options.Enumeration)
	if err == nil {
		r.wins = options.WINS
		r.requestCounters = options.RequestCounters
	}
	return r, err
}

// NewWithEnumeration constructs a native-winbind responder with enumeration controlled by enabled.
func NewWithEnumeration(profileID string, borrow identityquery.Borrow, limits netutil.Limits, enabled bool) (*Responder, error) {
	r, err := New(profileID, borrow, limits)
	if err == nil {
		r.enumeration = enabled
		if enabled && r.limits.MaxBytes < EnumerationConnectionBytes {
			return nil, errors.New("native enumeration byte budget is smaller than its connection reservation")
		}
	}
	return r, err
}

// ConnectionReservation reports the byte reservation required for one connection.
func (r *Responder) ConnectionReservation() int64 {
	if r != nil && r.enumeration {
		return EnumerationConnectionBytes
	}
	return ConnectionBytes
}

// New constructs a native-winbind responder with enumeration and WINS disabled.
func New(profileID string, borrow identityquery.Borrow, limits netutil.Limits) (*Responder, error) {
	profile, err := protocol.NativeWinbindProfileByID(profileID)
	if err != nil {
		return nil, fmt.Errorf("select winbind responder profile: %w", err)
	}
	if borrow == nil {
		return nil, errors.New("native winbind requires a read-only generation provider")
	}
	limits, err = netutil.ChildLimits(limits, netutil.Limits{})
	if err != nil {
		return nil, fmt.Errorf("configure winbind responder limits: %w", err)
	}
	if limits.MaxBytes < ConnectionBytes {
		return nil, errors.New("native winbind byte budget is smaller than its connection reservation")
	}
	return &Responder{profile: profile, borrow: borrow, limits: limits}, nil
}

// Serve handles a public Winbind connection, requiring interface negotiation
// before dispatching other commands.
func (r *Responder) Serve(ctx context.Context, conn net.Conn) error {
	if r == nil || r.borrow == nil || ctx == nil || conn == nil {
		return errors.New("native winbind requires a responder, lifecycle and connection")
	}
	negotiated := false
	return nsssession.Serve(ctx, conn, r.limits, nsssession.Protocol[*protocol.NativeWinbindRequest]{ //nolint:wrapcheck // Keep the existing transport error surface.
		Name:            "native winbind",
		Read:            r.profile.ReadRequest,
		RequestCounters: r.requestCounters,
		Respond: func(ctx context.Context, request *protocol.NativeWinbindRequest, enumeration *identityquery.EnumerationSession) ([]byte, nsssession.Exit, error) {
			var reply []byte
			var err error
			if !negotiated && request.Command != 0 {
				reply, err = protocol.MarshalNativeWinbindResponse(false, nil, nil)
				err = errors.Join(err, queryError(identityquery.InvalidRequest, "interface negotiation is required"))
			} else {
				reply, err = r.respond(ctx, request, enumeration)
			}
			negotiated = negotiated || request.Command == 0 && err == nil
			switch {
			case reply == nil:
				return nil, nsssession.StopUnlessCanceled, err
			case !negotiated:
				return reply, nsssession.Stop, err
			default:
				return reply, nsssession.Continue, err
			}
		},
	})
}

func queryError(code identityquery.Code, message string) error {
	return &identityquery.Error{Code: code, Cause: errors.New(message)}
}

// Respond processes one decoded public native-winbind request.
func (r *Responder) Respond(ctx context.Context, request *protocol.NativeWinbindRequest) ([]byte, error) {
	return r.respond(ctx, request, nil)
}

func (r *Responder) respond(ctx context.Context, request *protocol.NativeWinbindRequest, enumeration *identityquery.EnumerationSession) ([]byte, error) {
	if r == nil || r.borrow == nil {
		return nil, queryError(identityquery.Unavailable, "native winbind responder is unavailable")
	}
	data, extra, err := r.handle(ctx, request, enumeration)
	if err == nil {
		var encodeErr error
		var response []byte
		response, encodeErr = protocol.MarshalNativeWinbindResponse(true, data, extra)
		if encodeErr == nil {
			return response, nil
		}
		err = &identityquery.Error{Code: identityquery.TooLarge, Cause: encodeErr}
	}
	if enumeration != nil && request != nil && identityquery.CodeOf(err) != identityquery.EnumerationEnd {
		command, _ := r.profile.Command(request.Command)
		if isEnumerationCommand(command) {
			// Stock NSS treats every native ERROR as EOF. Close the session
			// instead so provider/policy failures remain transport failures.
			return nil, err
		}
	}
	response, encodeErr := protocol.MarshalNativeWinbindResponse(false, nil, nil)
	return response, errors.Join(err, encodeErr)
}

func (r *Responder) handle(ctx context.Context, request *protocol.NativeWinbindRequest, enumeration *identityquery.EnumerationSession) ([]byte, []byte, error) {
	if ctx == nil || request == nil || len(request.Data) != protocol.NativeWinbindRequestData {
		return nil, nil, queryError(identityquery.InvalidRequest, "invalid native winbind request")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("winbind request canceled: %w", err)
	}
	command, known := r.profile.Command(request.Command)
	if !known {
		return nil, nil, queryError(identityquery.Unsupported, "unknown native command")
	}
	if supported, reason := commandPolicy(command); !supported {
		return nil, nil, queryError(identityquery.Unsupported, reason)
	}
	allowedFlags := uint32(fromNSS)
	if command == protocol.CmdNameInterfaceVersion {
		// Stock clients mark their recursive socket-version bootstrap this way;
		// it grants neither private-pipe access nor internal dispatch.
		allowedFlags |= wbFlagRecursiveBootstrap
	}
	if request.WBFlags & ^allowedFlags != 0 || request.Flags != 0 && command != protocol.CmdNameDSGetDCName {
		return nil, nil, queryError(identityquery.Unsupported, "unsupported public request flags")
	}
	return r.dispatch(ctx, command, request, enumeration)
}

func (r *Responder) dispatch(ctx context.Context, command string, request *protocol.NativeWinbindRequest, enumeration *identityquery.EnumerationSession) ([]byte, []byte, error) {
	if isEnumerationCommand(command) {
		if len(request.Extra) != 0 || request.Domain != "" {
			return nil, nil, queryError(identityquery.InvalidRequest, "unexpected enumeration selector or extra data")
		}
		return r.enumerate(ctx, command, request, enumeration)
	}
	switch command {
	case protocol.CmdNameWINSByName, protocol.CmdNameWINSByIP:
		return r.winsQuery(ctx, command, request)
	case protocol.CmdNameInterfaceVersion, protocol.CmdNameInfo, protocol.CmdNamePing:
		return r.bootstrapReply(command, request.Extra)
	case protocol.CmdNameGetPWName, protocol.CmdNameGetPWUID, protocol.CmdNameGetPWSID, protocol.CmdNameGetGRName, protocol.CmdNameGetGRGID, protocol.CmdNameGetGroups:
		if len(request.Extra) != 0 {
			return nil, nil, queryError(identityquery.InvalidRequest, "unexpected lookup extra data")
		}
	case protocol.CmdNameLookupSID, protocol.CmdNameLookupName, protocol.CmdNameGetUserSIDs, protocol.CmdNameGetUserDomGroups, protocol.CmdNameDomainName, protocol.CmdNameNetBIOSName, protocol.CmdNameDomainInfo, protocol.CmdNameGetDCName, protocol.CmdNameDSGetDCName:
		if len(request.Extra) != 0 {
			return nil, nil, queryError(identityquery.InvalidRequest, "unexpected SID lookup extra data")
		}
		if command == protocol.CmdNameDSGetDCName {
			if _, err := nativeDCFlags(request); err != nil {
				return nil, nil, err
			}
		}
	case protocol.CmdNameSIDsToXIDs, protocol.CmdNameXIDsToSIDs, protocol.CmdNameLookupRIDs, protocol.CmdNameLookupSIDs, protocol.CmdNameGetSIDAliases:
		if len(request.Extra) > protocol.NativeWinbindMaxExtra {
			return nil, nil, queryError(identityquery.TooLarge, "SID batch exceeds profile limit")
		}
	default:
		return nil, nil, queryError(identityquery.Unsupported, "command is not a public native identity query")
	}
	return r.borrowIdentityReply(ctx, command, request)
}

func (r *Responder) bootstrapReply(command string, extra []byte) ([]byte, []byte, error) {
	switch command {
	case protocol.CmdNameInterfaceVersion:
		if len(extra) != 0 {
			return nil, nil, queryError(identityquery.InvalidRequest, "unexpected version request data")
		}
		return nativeVersionReply(r.profile.InterfaceVersion())
	case protocol.CmdNameInfo:
		if len(extra) != 0 {
			return nil, nil, queryError(identityquery.InvalidRequest, "unexpected info request data")
		}
		data := make([]byte, 1+fstringSize)
		data[0] = '\\'
		return data, nil, putString(data[1:], "adbind")
	case protocol.CmdNamePing:
		if len(extra) != 0 {
			return nil, nil, queryError(identityquery.InvalidRequest, "unexpected ping request data")
		}
		return nil, nil, nil
	default:
		return nil, nil, queryError(identityquery.Unsupported, "command is not a public native identity query")
	}
}

func nativeVersionReply(version int) ([]byte, []byte, error) {
	value := int64(version)
	if value < 0 || value > math.MaxUint32 {
		return nil, nil, queryError(identityquery.InvalidMapping, "interface version is outside the native uint32 range")
	}
	data := make([]byte, winbindWordBytes)
	binary.LittleEndian.PutUint32(data, uint32(value))
	return data, nil, nil
}

func (r *Responder) borrowIdentityReply(ctx context.Context, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	var data, extra []byte
	called := false
	err := r.borrow(ctx, func(ctx context.Context, service *identityquery.Service) error {
		called = true
		if service == nil {
			return queryError(identityquery.Unavailable, "identity query service is not ready")
		}
		return service.Atomic(ctx, func(ctx context.Context) error {
			var err error
			switch command {
			case protocol.CmdNameGetPWName, protocol.CmdNameGetPWUID, protocol.CmdNameGetPWSID, protocol.CmdNameGetGRName, protocol.CmdNameGetGRGID, protocol.CmdNameGetGroups:
				data, extra, err = r.posix(ctx, service, command, request)
			case protocol.CmdNameDomainName, protocol.CmdNameNetBIOSName, protocol.CmdNameDomainInfo, protocol.CmdNameGetDCName, protocol.CmdNameDSGetDCName:
				data, extra, err = r.metadata(ctx, service, command, request)
			default:
				data, extra, err = r.sid(ctx, service, command, request)
			}
			return err
		})
	})
	if err != nil {
		return nil, nil, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return nil, nil, fmt.Errorf("winbind identity query canceled: %w", ctxErr)
	}
	if !called {
		return nil, nil, queryError(identityquery.Unavailable, "identity query service is not ready")
	}
	return data, extra, nil
}

func putString(field []byte, value string) error {
	if len(value) >= len(field) || !utf8.ValidString(value) || strings.ContainsAny(value, "\x00\r\n") {
		return queryError(identityquery.InvalidMapping, "identity field cannot be represented as a native string")
	}
	copy(field, value)
	return nil
}

func requestName(service *identityquery.Service, request *protocol.NativeWinbindRequest) (string, error) {
	name, err := protocol.NativeWinbindString(request.Data[:fstringSize])
	if err != nil {
		return "", &identityquery.Error{Code: identityquery.InvalidRequest, Cause: err}
	}
	if request.Domain != "" {
		qualified, err := service.QualifiedName(request.Domain, name)
		if err != nil {
			return qualified, fmt.Errorf("qualify winbind request name: %w", err)
		}
		return qualified, nil
	}
	return name, nil
}

func nativeName(ctx context.Context, service *identityquery.Service, domain, account string) (string, error) {
	netbios, err := service.NetbiosName(ctx, domain)
	if err != nil {
		return "", fmt.Errorf("resolve NetBIOS domain name: %w", err)
	}
	return netbios + "\\" + account, nil
}

func (r *Responder) posix(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	switch command {
	case protocol.CmdNameGetPWName, protocol.CmdNameGetPWUID, protocol.CmdNameGetPWSID:
		return nativePasswdReply(ctx, service, command, request)
	case protocol.CmdNameGetGRName, protocol.CmdNameGetGRGID:
		return nativeGroupReply(ctx, service, command, request)
	case protocol.CmdNameGetGroups:
		name, err := requestName(service, request)
		if err != nil {
			return nil, nil, err
		}
		membership, err := service.NativeGroups(ctx, name)
		if err != nil {
			return nil, nil, fmt.Errorf("look up winbind user groups: %w", err)
		}
		count := 1 + len(membership.Supplementary)
		if count > protocol.NativeWinbindMaxExtra/winbindWordBytes {
			return nil, nil, queryError(identityquery.TooLarge, "native membership exceeds profile limit")
		}
		data, extra := make([]byte, winbindWordBytes), make([]byte, winbindWordBytes*count)
		binary.LittleEndian.PutUint32(data, uint32(count))
		binary.LittleEndian.PutUint32(extra, membership.Primary)
		for i, gid := range membership.Supplementary {
			binary.LittleEndian.PutUint32(extra[winbindWordBytes*(i+1):], gid)
		}
		return data, extra, nil
	}
	return nil, nil, queryError(identityquery.Unsupported, "unsupported native POSIX query")
}

func nativePasswdReply(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	var user *ldapattr.UserInfo
	var err error
	switch command {
	case protocol.CmdNameGetPWUID:
		user, err = service.UserByUID(ctx, binary.LittleEndian.Uint32(request.Data))
	case protocol.CmdNameGetPWSID:
		sid, parseErr := protocol.NativeWinbindString(request.Data[:fstringSize])
		if parseErr != nil {
			return nil, nil, fmt.Errorf("look up winbind passwd entry: %w", parseErr)
		}
		user, err = service.UserBySID(ctx, sid)
	default:
		name, nameErr := requestName(service, request)
		if nameErr != nil {
			return nil, nil, fmt.Errorf("look up winbind passwd entry: %w", nameErr)
		}
		user, err = service.UserByName(ctx, name)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("look up winbind passwd entry: %w", err)
	}
	if user == nil {
		return nil, nil, queryError(identityquery.InvalidMapping, "user lookup returned no identity")
	}
	if domainErr := checkDomain(ctx, service, request.Domain, user.Domain); domainErr != nil {
		return nil, nil, domainErr
	}
	record, err := nativeUserRecord(ctx, service, user)
	return record.Data, record.Extra, err
}

func nativeGroupReply(ctx context.Context, service *identityquery.Service, command string, request *protocol.NativeWinbindRequest) ([]byte, []byte, error) {
	var group *ldapattr.GroupInfo
	var err error
	if command == protocol.CmdNameGetGRGID {
		group, err = service.NativeGroupByGID(ctx, binary.LittleEndian.Uint32(request.Data))
	} else {
		name, nameErr := requestName(service, request)
		if nameErr != nil {
			return nil, nil, fmt.Errorf("look up winbind group entry: %w", nameErr)
		}
		group, err = service.NativeGroupByName(ctx, name)
	}
	if err != nil {
		return nil, nil, fmt.Errorf("look up winbind group entry: %w", err)
	}
	if group == nil {
		return nil, nil, queryError(identityquery.InvalidMapping, "group lookup returned no identity")
	}
	if domainErr := checkDomain(ctx, service, request.Domain, group.Domain); domainErr != nil {
		return nil, nil, domainErr
	}
	record, err := nativeGroupRecord(ctx, service, group)
	return record.Data, record.Extra, err
}

func nativeUserRecord(ctx context.Context, service *identityquery.Service, user *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
	if user == nil {
		return identityquery.EnumerationRecord{}, queryError(identityquery.InvalidMapping, "user lookup returned no identity")
	}
	name, err := nativeName(ctx, service, user.Domain, user.Username)
	if err != nil {
		return identityquery.EnumerationRecord{}, err
	}
	data := make([]byte, winbindPWRecordSize)
	for _, field := range [...]struct {
		offset int
		text   string
	}{
		{winbindPWNameOffset, name},
		{winbindPWPasswdOffset, "*"},
		{winbindPWGecosOffset, user.Gecos},
		{winbindPWDirOffset, user.HomeDirectory},
		{winbindPWShellOffset, user.Shell},
	} {
		if err := putString(data[field.offset:field.offset+fstringSize], field.text); err != nil {
			return identityquery.EnumerationRecord{}, err
		}
	}
	binary.LittleEndian.PutUint32(data[winbindPWUIDOffset:], user.UID)
	binary.LittleEndian.PutUint32(data[winbindPWGIDOffset:], user.GID)
	return identityquery.EnumerationRecord{Data: data}, nil
}

func nativeGroupRecord(ctx context.Context, service *identityquery.Service, group *ldapattr.GroupInfo) (identityquery.EnumerationRecord, error) {
	if group == nil {
		return identityquery.EnumerationRecord{}, queryError(identityquery.InvalidMapping, "group lookup returned no identity")
	}
	name, err := nativeName(ctx, service, group.Domain, group.Name)
	if err != nil {
		return identityquery.EnumerationRecord{}, err
	}
	data := make([]byte, winbindGRRecordSize)
	if err := putString(data[winbindGRNameOffset:winbindGRNameOffset+fstringSize], name); err != nil {
		return identityquery.EnumerationRecord{}, err
	}
	if err := putString(data[winbindGRPasswdOffset:winbindGRPasswdOffset+fstringSize], "*"); err != nil {
		return identityquery.EnumerationRecord{}, err
	}
	binary.LittleEndian.PutUint32(data[winbindGRGIDOffset:], group.GID)
	members, memberCount, memberErr := nativeGroupMembers(ctx, service, group.Members)
	if memberErr != nil {
		return identityquery.EnumerationRecord{}, memberErr
	}
	binary.LittleEndian.PutUint32(data[winbindGRNumMembersOffset:], memberCount)
	return identityquery.EnumerationRecord{Data: data, Extra: members}, nil
}

func nativeGroupMembers(ctx context.Context, service *identityquery.Service, names []string) ([]byte, uint32, error) {
	var members bytes.Buffer
	var memberCount uint32
	for i, member := range names {
		if err := ctx.Err(); err != nil {
			return nil, 0, fmt.Errorf("winbind group member lookup canceled: %w", err)
		}
		user, err := service.UserByName(ctx, member)
		if err != nil {
			return nil, 0, fmt.Errorf("resolve winbind group member: %w", err)
		}
		qualified, err := nativeName(ctx, service, user.Domain, user.Username)
		if err != nil {
			return nil, 0, err
		}
		if !utf8.ValidString(qualified) || strings.ContainsAny(qualified, ",\x00\r\n") {
			return nil, 0, queryError(identityquery.InvalidMapping, "invalid native group member")
		}
		separator := 0
		if i > 0 {
			separator = 1
		}
		if len(qualified) > protocol.NativeWinbindMaxExtra-members.Len()-separator-1 {
			return nil, 0, queryError(identityquery.TooLarge, "native group member payload exceeds profile limit")
		}
		if i > 0 {
			members.WriteByte(',')
		}
		members.WriteString(qualified)
		memberCount++
	}
	members.WriteByte(0)
	return members.Bytes(), memberCount, nil
}

func checkDomainDNS(expected, actual string) error {
	if expected != "" && !strings.EqualFold(expected, actual) {
		return queryError(identityquery.InvalidRequest, "native request domain does not own result")
	}
	return nil
}

func checkDomain(ctx context.Context, service *identityquery.Service, selector, actual string) error {
	if selector == "" {
		return nil
	}
	info, err := service.DomainInfo(ctx, selector)
	if err != nil {
		return fmt.Errorf("resolve requested winbind domain: %w", err)
	}
	return checkDomainDNS(info.DNSName, actual)
}
