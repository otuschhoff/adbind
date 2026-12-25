// Package sssdifp implements an allowlisted read-only SSSD InfoPipe object API.
package sssdifp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// Name and Root identify the InfoPipe service on D-Bus. Name is claimed
// without queuing; Root is the base path for its identity objects.
const (
	Name                                  = "org.freedesktop.sssd.infopipe"
	Root                  dbus.ObjectPath = "/org/freedesktop/sssd/infopipe"
	properties                            = "org.freedesktop.DBus.Properties"
	introspectable                        = "org.freedesktop.DBus.Introspectable"
	dbusDaemonName                        = "org.freedesktop.DBus"
	dbusPeerInterface                     = "org.freedesktop.DBus.Peer"
	dbusRequestNameMethod                 = "org.freedesktop.DBus.RequestName"
	dbusErrLimitsExceeded                 = "org.freedesktop.DBus.Error.LimitsExceeded"
)

// Options selects the local bus, SSSD compatibility profile, typed query
// provider, and caller policy. Work optionally shares admission capacity with
// other services; the InfoPipe-specific limits still apply.
type Options struct {
	Socket, Profile string
	Borrow          identityquery.Borrow
	Policy          queryaccess.Policy
	Limits          netutil.Limits
	Work            *netutil.Work
	RequestCounters *stats.RequestCounters
}

// Service owns the InfoPipe bus connection and dispatches admitted read-only
// calls under the configured Unix UID policy.
type Service struct {
	ctx             context.Context
	cancel          context.CancelFunc
	conn            *dbus.Conn
	wire            net.Conn
	borrow          identityquery.Borrow
	requestCounters *stats.RequestCounters
	policy          queryaccess.Policy
	work, local     *netutil.Work
	limits          netutil.Limits
	rejected        chan rejectedCall
	tickets         sync.Map
	done            chan struct{}
	denials         atomic.Uint64
	owned           atomic.Bool
	closeOnce       sync.Once
	closeErr        error
	wireOnce        sync.Once
	wireErr         error
}
type rejectedCall struct {
	sender string
	serial uint32
}

// Status reports whether the service is connected and owns its bus name,
// along with caller denials and local admission usage.
type Status struct {
	Name          string                    `json:"name"`
	Connected     bool                      `json:"connected"`
	AccessDenials uint64                    `json:"access_denials"`
	Admission     netutil.AdmissionSnapshot `json:"admission"`
}

func validateStartOptions(ctx context.Context, opts Options) (netutil.Limits, error) {
	if ctx == nil || opts.Borrow == nil {
		return netutil.Limits{}, errors.New("InfoPipe requires lifecycle and typed query generation")
	}
	if err := ctx.Err(); err != nil {
		return netutil.Limits{}, fmt.Errorf("start InfoPipe service: %w", err)
	}
	if _, err := protocol.SSSDProfileByID(opts.Profile); err != nil {
		return netutil.Limits{}, fmt.Errorf("load InfoPipe SSSD profile: %w", err)
	}
	if opts.Policy.Family() != queryaccess.InfoPipe {
		return netutil.Limits{}, errors.New("InfoPipe requires its own caller policy")
	}
	if !filepath.IsAbs(opts.Socket) || filepath.Clean(opts.Socket) != opts.Socket {
		return netutil.Limits{}, errors.New("InfoPipe bus socket must be canonical and absolute")
	}
	limits, err := netutil.ChildLimits(opts.Limits, netutil.Limits{})
	if err != nil {
		return netutil.Limits{}, fmt.Errorf("configure InfoPipe limits: %w", err)
	}
	if limits.MaxBytes < netutil.InfoPipeRequestBytes {
		return netutil.Limits{}, errors.New("InfoPipe cannot reserve a complete query")
	}
	return limits, nil
}

// Start connects to the configured absolute Unix socket, authenticates with
// the effective process UID, and claims [Name] without queuing. It returns an
// error if it cannot become the primary owner. Canceling ctx begins shutdown;
// use [Service.Close] to wait for admitted calls to drain.
func Start(ctx context.Context, opts Options) (*Service, error) {
	limits, err := validateStartOptions(ctx, opts)
	if err != nil {
		return nil, err
	}
	lifecycle, cancel := context.WithCancel(ctx)
	ownsWork := opts.Work == nil
	s := &Service{ctx: lifecycle, cancel: cancel, borrow: opts.Borrow, requestCounters: opts.RequestCounters, policy: opts.Policy, work: opts.Work, local: netutil.NewWork(limits), limits: limits, rejected: make(chan rejectedCall, limits.MaxWorkers), done: make(chan struct{})}
	if ownsWork {
		s.work = netutil.NewWork(limits)
	}
	cleanupOnFailure := func() {
		cancel()
		s.local.Stop()
		if ownsWork {
			s.work.Stop()
		}
	}
	start, cancelStart := context.WithTimeout(lifecycle, limits.IOTimeout)
	defer cancelStart()
	wire, err := (&net.Dialer{}).DialContext(start, "unix", opts.Socket)
	if err != nil {
		cleanupOnFailure()
		return nil, fmt.Errorf("connect InfoPipe bus: %w", err)
	}
	s.wire = wire
	// closeWire retains the first close error for startup failure or Close.
	context.AfterFunc(lifecycle, func() { _ = s.closeWire() })
	wireBound := &boundedConn{Conn: wire, timeout: limits.IOTimeout, failed: s.cancel}
	if setDeadlineErr := wire.SetDeadline(time.Now().Add(limits.IOTimeout)); setDeadlineErr != nil {
		cleanupOnFailure()
		return nil, errors.Join(fmt.Errorf("set InfoPipe startup deadline: %w", setDeadlineErr), wire.Close())
	}
	if err := s.initializeBus(start, wireBound); err != nil {
		cleanupOnFailure()
		err = errors.Join(err, s.closeWire())
		if s.conn != nil {
			err = errors.Join(err, networkCloseError(s.conn.Close()))
		}
		return nil, fmt.Errorf("initialize InfoPipe bus: %w", err)
	}
	s.owned.Store(true)
	rejectDone := make(chan struct{})
	go func() {
		defer close(rejectDone)
		defer func() {
			if recover() != nil {
				s.cancel()
			}
		}()
		s.rejectLoop()
	}()
	go func() { defer close(s.done); <-s.conn.Context().Done(); s.cancel(); <-rejectDone }()
	return s, nil
}

func (s *Service) initializeBus(start context.Context, wire *boundedConn) error {
	var err error
	s.conn, err = dbus.NewConn(wire, dbus.WithContext(s.ctx), dbus.WithHandler(s), dbus.WithIncomingInterceptor(s.incoming))
	if err != nil {
		return fmt.Errorf("create D-Bus connection: %w", err)
	}
	if err := s.conn.Auth([]dbus.Auth{dbus.AuthExternal(strconv.Itoa(os.Geteuid()))}); err != nil {
		return fmt.Errorf("authenticate to D-Bus: %w", err)
	}
	if err := s.conn.Hello(); err != nil {
		return fmt.Errorf("register D-Bus connection: %w", err)
	}
	if err := wire.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("clear D-Bus startup read deadline: %w", err)
	}
	var owner uint32
	if err := s.conn.BusObject().CallWithContext(start, dbusRequestNameMethod, 0, Name, uint32(dbus.NameFlagDoNotQueue)).Store(&owner); err != nil {
		return fmt.Errorf("request InfoPipe bus name: %w", err)
	}
	if owner != uint32(dbus.RequestNameReplyPrimaryOwner) {
		return errors.New("InfoPipe bus name is already owned or unavailable")
	}
	return nil
}

// Done closes after the bus connection and rejection loop stop. Use Close to
// also wait for admitted calls to drain.
func (s *Service) Done() <-chan struct{} {
	if s == nil {
		return nil
	}
	return s.done
}

// Snapshot reads the current connection, authorization, and local admission
// status without contacting the bus.
func (s *Service) Snapshot() Status {
	if s == nil {
		return Status{Name: Name}
	}
	return Status{
		Name:          Name,
		Connected:     s.owned.Load() && s.ctx != nil && s.ctx.Err() == nil && s.conn != nil && s.conn.Connected(),
		AccessDenials: s.denials.Load(),
		Admission:     s.local.Admission(),
	}
}

// Close stops admission and closes the bus connection once, then waits for
// shutdown and in-flight calls within ctx and the configured shutdown timeout.
func (s *Service) Close(ctx context.Context) error {
	if s == nil || s.done == nil {
		return nil
	}
	if ctx == nil {
		return errors.New("InfoPipe shutdown requires context")
	}
	wait, cancel := context.WithTimeout(ctx, s.limits.ShutdownTimeout)
	defer cancel()
	s.closeOnce.Do(func() {
		s.local.Stop()
		if s.cancel != nil {
			s.cancel()
		}
		var connErr error
		if s.conn != nil {
			connErr = networkCloseError(s.conn.Close())
		}
		s.closeErr = errors.Join(s.closeWire(), connErr)
	})
	select {
	case <-s.done:
	case <-wait.Done():
		return errors.Join(s.closeErr, wait.Err())
	}
	return errors.Join(s.closeErr, s.local.WaitContext(wait))
}

func (s *Service) incoming(msg *dbus.Message) {
	if s == nil || msg == nil {
		return
	}
	if msg.Type == dbus.TypeSignal {
		if lostServiceName(msg) {
			s.owned.Store(false)
			s.cancel()
		}
		return
	}
	if msg.Type != dbus.TypeMethodCall {
		return
	}
	if s.local.Acquire(netutil.InfoPipeRequestBytes) {
		if s.work.Acquire(netutil.InfoPipeRequestBytes) {
			s.tickets.Store(msg, struct{}{})
			// godbus otherwise handles Peer outside the authenticated dispatcher.
			if iface, _ := msg.Headers[dbus.FieldInterface].Value().(string); iface == dbusPeerInterface {
				msg.Headers[dbus.FieldInterface] = dbus.MakeVariant(Name + ".UnsupportedPeer")
			}
			return
		}
		s.local.Release(netutil.InfoPipeRequestBytes)
	}
	sender, _ := msg.Headers[dbus.FieldSender].Value().(string)
	select {
	case s.rejected <- rejectedCall{sender: sender, serial: msg.Serial()}:
	default:
		s.cancel()
	}
	// Reject before godbus starts a handler goroutine; never queue provider work.
	*msg = dbus.Message{Type: dbus.TypeSignal, Headers: map[dbus.HeaderField]dbus.Variant{
		dbus.FieldInterface: dbus.MakeVariant(Name + ".Discarded"), dbus.FieldMember: dbus.MakeVariant("Discarded"), dbus.FieldPath: dbus.MakeVariant(Root),
	}}
}

func lostServiceName(msg *dbus.Message) bool {
	sender, _ := msg.Headers[dbus.FieldSender].Value().(string)
	iface, _ := msg.Headers[dbus.FieldInterface].Value().(string)
	member, _ := msg.Headers[dbus.FieldMember].Value().(string)
	if sender != dbusDaemonName || iface != dbusDaemonName || member != "NameLost" || len(msg.Body) != 1 {
		return false
	}
	lost, ok := msg.Body[0].(string)
	return ok && lost == Name
}

func (s *Service) rejectLoop() {
	defer func() {
		if recover() != nil {
			s.cancel()
		}
	}()
	for {
		select {
		case <-s.ctx.Done():
			return
		case msg := <-s.rejected:
			sender := msg.sender
			if sender == "" {
				continue
			}
			reply := &dbus.Message{Type: dbus.TypeError, Headers: map[dbus.HeaderField]dbus.Variant{
				dbus.FieldDestination: dbus.MakeVariant(sender), dbus.FieldReplySerial: dbus.MakeVariant(msg.serial), dbus.FieldErrorName: dbus.MakeVariant(dbusErrLimitsExceeded), dbus.FieldSignature: dbus.MakeVariant(dbus.SignatureOf("")),
			}, Body: []any{"InfoPipe request capacity exceeded"}}
			ctx, cancel := context.WithTimeout(s.ctx, s.limits.IOTimeout)
			call := s.conn.SendWithContext(ctx, reply, make(chan *dbus.Call, 1))
			select {
			case <-ctx.Done():
			case <-call.Done:
			}
			cancel()
		}
	}
}

// LookupObject routes every path to the service so it can authorize the caller
// before resolving the object.
//
//nolint:ireturn // godbus.Handler requires a dbus.ServerObject return.
func (s *Service) LookupObject(dbus.ObjectPath) (dbus.ServerObject, bool) { return s, true }

// LookupInterface defers interface selection to the authenticated dispatcher.
//
//nolint:ireturn // godbus.ServerObject requires a dbus.Interface return.
func (s *Service) LookupInterface(string) (dbus.Interface, bool) { return s, true }

// LookupMethod routes every method name to the same dispatcher, which checks
// the allowlist after caller authorization.
//
//nolint:ireturn // godbus.Interface requires a dbus.Method return.
func (s *Service) LookupMethod(string) (dbus.Method, bool) { return s, true }

// NumArguments reports zero reflected arguments because DecodeArguments
// supplies the original D-Bus message instead.
func (s *Service) NumArguments() int { return 0 }

// NumReturns reports zero reflected return values because Call sends its own
// reply for admitted requests.
func (s *Service) NumReturns() int { return 0 }

// ArgumentValue returns nil because the dispatcher has no reflected arguments.
func (s *Service) ArgumentValue(int) any { return nil }

// ReturnValue returns nil because replies are not produced by reflection.
func (s *Service) ReturnValue(int) any { return nil }

// DecodeArguments passes the original D-Bus message to Call so it can check
// admission and authenticate the sender before interpreting the body.
func (s *Service) DecodeArguments(_ *dbus.Conn, _ string, msg *dbus.Message, _ []any) ([]any, error) {
	return []any{msg}, nil
}

// Call accepts one admitted D-Bus message, resolves and authorizes its sender's
// Unix UID, and dispatches the request. For admitted messages it writes any
// requested reply before releasing admission and returns no values to godbus.
func (s *Service) Call(args ...any) ([]any, error) {
	if s == nil {
		return nil, dbusError("ServiceUnknown", "InfoPipe service is unavailable")
	}
	if len(args) != 1 {
		return nil, dbusError("InvalidArgs", "InfoPipe requires one authenticated message")
	}
	msg, ok := args[0].(*dbus.Message)
	if !ok {
		return nil, dbusError("InvalidArgs", "invalid InfoPipe invocation")
	}
	if _, ok := s.tickets.LoadAndDelete(msg); !ok {
		return nil, dbusError("AccessDenied", "InfoPipe request was not admitted")
	}
	defer s.local.Release(netutil.InfoPipeRequestBytes)
	defer s.work.Release(netutil.InfoPipeRequestBytes)
	start := time.Now()
	var sourceErr, err error
	var result []any
	defer func() { s.observeCall(start, sourceErr) }()
	ctx, cancel := context.WithTimeout(s.ctx, s.limits.RequestTimeout)
	defer cancel()
	replyExpected := msg.Flags&dbus.FlagNoReplyExpected == 0
	msg.Flags |= dbus.FlagNoReplyExpected
	// Keep admission through encoding and the synchronous bus write instead of
	// releasing it before godbus's normal post-Call reply path.
	defer func() {
		if recovered := recover(); recovered != nil {
			internalErr := fmt.Errorf("infopipe handler panicked: %v", recovered)
			err = internalErr
			sourceErr = internalErr
		}
		sourceErr = s.completeCall(msg, replyExpected, result, err, sourceErr)
	}()
	result, err = s.callAdmitted(ctx, msg, &sourceErr)
	return nil, nil
}

func (s *Service) observeCall(start time.Time, observed error) {
	if identityquery.CodeOf(observed) == identityquery.NotFound {
		observed = nil
	}
	s.requestCounters.ObserveRequest("infopipe", time.Since(start), observed, observed != nil)
}

func (s *Service) completeCall(msg *dbus.Message, replyExpected bool, result []any, err, sourceErr error) error {
	if sourceErr == nil {
		sourceErr = err
	}
	if replyExpected {
		if sendErr := s.writeReply(msg, result, publicError(err)); sendErr != nil {
			return sendErr
		}
	}
	return sourceErr
}

func (s *Service) callAdmitted(ctx context.Context, msg *dbus.Message, sourceErr *error) ([]any, error) {
	sender, _ := msg.Headers[dbus.FieldSender].Value().(string)
	if !strings.HasPrefix(sender, ":") || len(sender) > 255 {
		return nil, dbusError("AccessDenied", "InfoPipe requires an authenticated unique bus sender")
	}
	var uid uint32
	if e := s.conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixUser", 0, sender).Store(&uid); e != nil {
		*sourceErr = e
		s.denials.Add(1)
		return nil, dbusError("AccessDenied", "unable to resolve InfoPipe bus sender")
	}
	if e := s.policy.AuthorizeUID(uid); e != nil {
		s.denials.Add(1)
		return nil, dbusError("AccessDenied", "InfoPipe caller is not authorized")
	}
	if !s.owned.Load() {
		return nil, dbusError("Disconnected", "InfoPipe bus name is not owned")
	}
	result, err := s.dispatch(ctx, msg)
	if err == nil {
		err = boundedReply(result)
	}
	if err != nil {
		return nil, err
	}
	return result, nil
}

type responseError struct {
	name, message string
}

func (e *responseError) Error() string { return e.name + ": " + e.message }
func (e *responseError) DBusError() (string, []any) {
	return e.name, []any{e.message}
}

func dbusError(name, message string) *responseError {
	return &responseError{name: "org.freedesktop.DBus.Error." + name, message: message}
}

func publicError(err error) *dbus.Error {
	if err == nil {
		return nil
	}
	if response, ok := errors.AsType[*responseError](err); ok {
		return dbus.NewError(response.name, []any{response.message})
	}
	name, message := "Failed", "identity query failed"
	switch identityquery.CodeOf(err) {
	case identityquery.NotFound:
		return dbus.NewError("sbus.Error.NotFound", []any{"directory identity not found"})
	case identityquery.InvalidRequest:
		name, message = "InvalidArgs", "invalid identity query"
	case identityquery.Unsupported:
		name, message = "NotSupported", "identity query is unsupported"
	case identityquery.Denied:
		name, message = "AccessDenied", "directory read denied"
	case identityquery.Busy:
		name, message = "LimitsExceeded", "identity generation is busy or stale"
	case identityquery.TooLarge:
		name, message = "LimitsExceeded", "complete identity result exceeds bounds"
	case identityquery.Cancelled:
		name, message = "Disconnected", "identity query cancelled"
	case identityquery.Deadline:
		name, message = "Timeout", "identity query timed out"
	case identityquery.Found, identityquery.InvalidMapping, identityquery.Ambiguous, identityquery.Unavailable, identityquery.EnumerationEnd:
	}
	return dbus.NewError("org.freedesktop.DBus.Error."+name, []any{message})
}
