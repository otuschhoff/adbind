package dcerpc

import (
	"context"
	"log/slog"

	"github.com/otuschhoff/adbind/pki/internal/dcerpc/errors"
	"github.com/otuschhoff/adbind/pki/internal/midl/uuid"
	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

var discardLogger = slog.New(slog.DiscardHandler)

func defaultLogger(logger *slog.Logger) *slog.Logger {
	if logger == nil {
		return discardLogger
	}
	return logger
}

// Option represents the common interface for DCE/RPC options.
type Option interface {
	is_rpcOption()
}

// CallOption represents the DCE/RPC Call option.
type CallOption interface {
	is_rpcCallOption()
}

// The option set.
type option struct {
	// The security context.
	Security *Security
	// The flag that indicates whether this is a fresh
	// security context.
	IsNewSecurity bool
	// The association group.
	Group *Group
	// The presentation context list.
	Presentations []*Presentation
	// The list of abstract syntaxes, note, this option
	// is exclusive with Presentations option.
	AbstractSyntaxes []*SyntaxID
	// The transfer syntaxes option. (One possible value is
	// NDR20).
	TransferSyntaxes []*SyntaxID
	// The verification trailer commands.
	Verify []*VerificationCommand
	// The debug logger.
	Logger *slog.Logger
	// The binding string.
	Bindings []string
	// The Error mapper.
	ErrorMappers []errors.Mapper
}

// TargetBinding returns the string representation without any trailing slashes or
// principal types, like "host/127.0.0.1" -> "127.0.0.1"
func (o *option) TargetBinding() string {
	if o == nil || o.Security == nil {
		return ""
	}
	return afterSym(afterSym(o.Security.TargetName, "\\"), "/")
}

// HasObjectUUID function returns `true` if set of options
// contains the ObjectUUID option.
func HasObjectUUID(opts any) (*uuid.UUID, bool) {
	switch opts := opts.(type) {
	case []CallOption:
		for i := range opts {
			if opt, ok := any(opts[i]).(ObjectUUIDOption); ok {
				return opt(), true
			}
		}
	case []Option:
		for i := range opts {
			if opt, ok := any(opts[i]).(ObjectUUIDOption); ok {
				return opt(), true
			}
		}
	}
	return nil, false
}

// SecurityContextOption defines the security options before establishing
// the security context.
type SecurityContextOption func(o *option)

// Option implementation.
func (SecurityContextOption) is_rpcOption() {}

// NoBindOption option indicates that no bind must be performed
// for this connection.
type NoBindOption struct{ Conn Conn }

// Option implementation.
func (NoBindOption) is_rpcOption() {}

// HasNoBind function returns `true` if set of options contains the
// NoBind option.
func HasNoBind(opts any) (Conn, bool) {
	switch opts := opts.(type) {
	case []Option:
		for i := range opts {
			if opt, ok := any(opts[i]).(NoBindOption); ok {
				return opt.Conn, true
			}
		}
	}
	return nil, false
}

// WithNoBind option is used to indicate, that no bind must be
// performed to the connection.
func WithNoBind(cc Conn) NoBindOption {
	return NoBindOption{Conn: cc}
}

// The ObjectUUID option.
type ObjectUUIDOption func() *uuid.UUID

// Option interface implementation.
func (ObjectUUIDOption) is_rpcOption() {}

// CallOption interface implementation.
func (ObjectUUIDOption) is_rpcCallOption() {}

// WithObjectUUID option specifies the object UUID for the RPC call.
// For more explicit scenarios, use InvokeObject RPC.
func WithObjectUUID(u *uuid.UUID) ObjectUUIDOption {
	if u == nil {
		u = &uuid.UUID{}
	}
	return ObjectUUIDOption(func() *uuid.UUID {
		return u
	})
}

// BindOption represents the DCE/RPC binding option.
type BindOption func(*option)

func (BindOption) is_rpcOption() {}

// withPresentation option specifies the existing presentation context
// to be used for possible security context negotiation.
func withPresentation(p *Presentation) BindOption {
	return BindOption(func(opt *option) {
		if p != nil && p.id != 0 {
			opt.Presentations = append([]*Presentation{p}, opt.Presentations...)
		}
	})
}

// WithGroup option specifies the association group for the
// connection or is used to initialize the association group id.
func WithGroup(g *Group) BindOption {
	return BindOption(func(opt *option) {
		if g != nil {
			opt.Group = g
		}
	})
}

// WithAbstractSyntax option specifies the abstract syntax for
// the DCE/RPC connection.
func WithAbstractSyntax(abstractSyntax *SyntaxID) BindOption {
	return BindOption(func(opt *option) {
		if abstractSyntax != nil {
			for _, tr := range opt.AbstractSyntaxes {
				if *tr == *abstractSyntax {
					return
				}
			}
			opt.AbstractSyntaxes = append(opt.AbstractSyntaxes, abstractSyntax)
		}
	})
}

// WithNDR20 option specifies the (default) NDR encoding.
func WithNDR20() BindOption {
	return BindOption(func(opt *option) {
		for _, tr := range opt.TransferSyntaxes {
			if tr.Is(TransferNDRSyntaxV2_0) {
				return
			}
		}
		opt.TransferSyntaxes = append(opt.TransferSyntaxes, TransferNDRSyntaxV2_0)
	})
}

// WithNDR64 option specifies the NDR64 encoding.
func WithNDR64() BindOption {
	return BindOption(func(opt *option) {
		for _, tr := range opt.TransferSyntaxes {
			if tr.Is(TransferNDR64SyntaxV1_0) {
				return
			}
		}
		opt.TransferSyntaxes = append(opt.TransferSyntaxes, TransferNDR64SyntaxV1_0)
	})
}

// WithVerifyBitMask option includes the bit-mask verification to the
// request verification trailer.
func WithVerifyBitMask(must bool) BindOption {
	return BindOption(func(opt *option) {
		opt.Verify = append(opt.Verify, &VerificationCommand{
			Command:  VerifyBitMask(0),
			Required: must,
		})
	})
}

// WithVerifyHeader2 option includes the header2 verification to the
// request verification trailer.
func WithVerifyHeader2(must bool) BindOption {
	return BindOption(func(opt *option) {
		opt.Verify = append(opt.Verify, &VerificationCommand{
			Command:  &VerifyHeader2{},
			Required: must,
		})
	})
}

// WithVerifyPresentation option includes the presentation verification
// to the request verification trailer.
func WithVerifyPresentation(must bool) BindOption {
	return BindOption(func(opt *option) {
		opt.Verify = append(opt.Verify, &VerificationCommand{
			Command:  &VerifyPresentation{},
			Required: must,
		})
	})
}

// SecurityOption represents the function on security context.
type SecurityOption func(*Security)

func (SecurityOption) is_rpcOption() {}

func (SecurityOption) is_secOption() {}

// NoHeaderSign option disables the header signing.
func NoHeaderSign() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.RequestHeaderSign = 0
	})
}

// The server can impersonate the client's security context while
// acting on behalf of the client. The server can access local
// resources as the client. If the server is local, it can access
// network resources as the client. If the server is remote, it can
// access only resources that are on the same computer as the server.
func Impersonate() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Impersonation = ImpersonationLevelImpersonate
	})
}

// The most powerful impersonation level. When this level is selected,
// the server (whether local or remote) can impersonate the client's
// security context while acting on behalf of the client. During
// impersonation, the client's credentials (both local and network) can
// be passed to any number of computers.
func Delegate() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Impersonation = ImpersonationLevelDelegate
	})
}

// The server can obtain the client's identity, and the server
// can impersonate the client to do ACL checks.
func Identify() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Impersonation = ImpersonationLevelIdentify
	})
}

// The client is anonymous to the server. The server process
// can impersonate the client, but the impersonation token does
// not contain any information about the client. This level is
// only supported over the local interprocess communication transport.
// All other transports silently promote this level to identify.
func Anonymize() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Impersonation = ImpersonationLevelAnonymous
	})
}

// WithInsecure option specifies the plain-text connection over RPC.
func WithInsecure() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Level = AuthLevelNone
		ctx.Type = AuthTypeNone
	})
}

// WithSign option specifies the connection with packet integrity check.
func WithSign() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Level = AuthLevelPktIntegrity
	})
}

// WithSeal option specifies the connection with packet stub encryption.
func WithSeal() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Level = AuthLevelPktPrivacy
	})
}

// WithKerberos configures the security context to authenticate with Kerberos
// using an otuschhoff/gokrb5/v9 client.
func WithKerberos(cl *client.Client, opts ...spnego.KRB5TokenAPREQOptions) SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.client = cl
		if len(opts) > 0 {
			ctx.krbOpts = opts[0]
		}
		if ctx.Type == AuthTypeNone {
			ctx.Type = AuthTypeKerberos
		}
	})
}

// WithSSPI configures the security context to authenticate using native Windows
// SSPI (current process/service logon or gMSA credentials).
func WithSSPI() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.useSSPI = true
		if ctx.Type == AuthTypeNone {
			ctx.Type = AuthTypeKerberos
		}
	})
}

// WithConnect option sepcifies the connect authentication level.
func WithConnect() SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Level = AuthLevelConnect
	})
}

// WithSecurityLevel option specifies the authenticate security level.
//
// Use this option to specify the security level for the connection.
func WithSecurityLevel(lvl AuthLevel) SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Level = lvl
	})
}

// WithSecurityProvider option specifies the authentication service provider
// (AuthTypeKerberos or AuthTypeGSSNegotiate).
func WithSecurityProvider(typ AuthType) SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.Type = typ
	})
}

// WithTargetName option specifies the target name.
//
// Use this option to set the SSP target name:
//
//	cli, err := winreg.NewWinregClient(ctx, conn, dcerpc.WithSeal(), dcerpc.WithTargetName("host/contoso.svc.net"))
func WithTargetName(n string) SecurityOption {
	return SecurityOption(func(ctx *Security) {
		ctx.TargetName = n
	})
}

// WithLogger option sets the debug logger.
//
// Specify this option to turn on the debug logging for the DCE/RPC connection:
//
//	conn, err := dcerpc.Dial(ctx, "contoso.net", dcerpc.WithLogger(slog.Default()))
func WithLogger(logger *slog.Logger) BindOption {
	return BindOption(func(o *option) {
		o.Logger = defaultLogger(logger)
	})
}

// WithEndpoint option specifies the string binding for the
// connection.
//
// You can specify exact binding string that should be used
// to establish the connection to the server, for example:
//
//	conn, err := dcerpc.Dial(ctx, "contoso.net", dcerpc.WithEndpoint("ncacn_ip_tcp:[48621]")
//
// This code should create a server connection, that will bind any transport
// to the TCP/IP port 48621.
//
// Alternatively, you can specify this option during NewXClient call, for example:
//
//	cli, err := winreg.NewWinregClient(ctx, conn, dcerpc.WithSeal(), dcerpc.WithEndpoint("ncacn_np:[winreg]"))
//
// This code should establish a new transport over a named pipe to the windows registry
// server.
func WithEndpoint(s string) BindOption {
	return BindOption(func(o *option) {
		o.Bindings = append(o.Bindings, s)
	})
}

// WithErrorMapper specifies the error mappers for the connection.
//
// Use this option to provide custom error mappers for the connection:
//
//	import "github.com/otuschhoff/adbind/pki/internal/msrpc/erref/win32"
//
//	cli, err := winreg.NewWinregClient(ctx, conn,
//	  dcerpc.WithSeal(), dcerpc.WithErrorMapper(win32.Mapper{}))
func WithErrorMapper(mapper ...errors.Mapper) BindOption {
	return BindOption(func(o *option) {
		o.ErrorMappers = append(o.ErrorMappers, mapper...)
	})
}

// ExtractSecurityOptions function extracts the security context options from
// the provided options set and returns a SecurityContextOption that applies
// them to an option struct.
func ExtractSecurityOptions(ctx context.Context, opts ...Option) SecurityContextOption {
	var secOpts []SecurityOption

	for i := range opts {
		if o, ok := opts[i].(SecurityOption); ok {
			secOpts = append(secOpts, o)
		}
	}

	return SecurityContextOption(func(o *option) {
		if len(secOpts) > 0 {
			if o.Security == nil {
				o.Security = &Security{}
			}
			for i := range secOpts {
				secOpts[i](o.Security)
			}
		}
	})
}

// ParseSecurityOptions function parses the security context options from the provided
// options set and returns an option struct with the SecurityOptions field populated.
func ParseSecurityOptions(ctx context.Context, opts ...Option) *option {
	option := &option{}

	for i := range opts {
		// first collect all security context options.
		if o, ok := opts[i].(SecurityContextOption); ok {
			o(option)
		}
	}

	return option
}

func ParseOptions(ctx context.Context, opts ...Option) (*option, error) {
	option := ParseSecurityOptions(ctx, opts...)
	option.Logger = discardLogger

	for i := range opts {
		switch o := any(opts[i]).(type) {
		case SecurityOption:
			if option.Security == nil {
				option.Security, option.IsNewSecurity = NewSecurity(), true
			}
			o(option.Security)
		case BindOption:
			o(option)
		}
	}

	if len(option.TransferSyntaxes) == 0 {
		option.TransferSyntaxes = []*SyntaxID{TransferNDRSyntaxV2_0}
	}

	if option.Security == nil {
		return option, ErrNoSecurityContext
	}

	if len(option.Presentations) == 0 {

		if len(option.AbstractSyntaxes) == 0 {
			return option, ErrNoPresentationContext
		}

		for i := range option.AbstractSyntaxes {
			option.Presentations = append(option.Presentations, NewPresentation(option.AbstractSyntaxes[i]))
		}
	}

	return option, nil
}
