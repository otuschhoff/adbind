package smb2

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/oiweiwei/go-smb2.fork"

	"github.com/otuschhoff/gokrb5/v9/client"
	"github.com/otuschhoff/gokrb5/v9/spnego"
)

type Dialect uint16

const (
	// SMB2.0.2 dialects.
	SMB202 Dialect = 0x0202
	// SMB2.1 dialects.
	SMB210 Dialect = 0x0210
	// SMB3.0 dialects.
	SMB300 Dialect = 0x0300
	// SMB3.0.2 dialects.
	SMB302 Dialect = 0x0302
	// SMB3.1.1 dialects.
	SMB311 Dialect = 0x0311
)

// DialerOption is a function that configures a SMB2/3 Dialer.
type DialerOption func(*smb2.Dialer)

// WithDialect returns a DialerOption that configures a SMB2/3 Dialer to
// use the specified dialect.
func WithDialect(dialect Dialect) DialerOption {
	return func(d *smb2.Dialer) {
		d.Negotiator.SpecifiedDialect = uint16(dialect)
	}
}

// WithSign returns a DialerOption that configures a SMB2/3 Dialer to
// require message signing.
func WithSign() DialerOption {
	return func(d *smb2.Dialer) {
		d.Negotiator.RequireMessageSigning = true
	}
}

// WithSeal returns a DialerOption that configures a SMB2/3 Dialer to
// use message encryption whenever possible.
func WithSeal() DialerOption {
	return func(d *smb2.Dialer) {
		d.Negotiator.UseMessageEncryption = true
	}
}

// WithKerberos returns a DialerOption that configures an SMB2/3 Dialer to
// authenticate with Kerberos/SPNEGO via otuschhoff/gokrb5/v9.
func WithKerberos(cl *client.Client, spn string, opts ...spnego.KRB5TokenAPREQOptions) DialerOption {
	return func(d *smb2.Dialer) {
		d.Initiator = KerberosInitiator(cl, spn, opts...)
	}
}

func NewDialer(opts ...DialerOption) *smb2.Dialer {
	d := &smb2.Dialer{}
	for _, opt := range opts {
		if opt != nil {
			opt(d)
		}
	}
	return d
}

type NamedPipe struct {
	*smb2.File
	Session         *smb2.Session
	Logger          *slog.Logger
	Address         string
	Port            int
	Timeout         time.Duration
	Dialer          *smb2.Dialer
	NetworkDialFunc func(ctx context.Context, network, address string) (net.Conn, error)
	ShareName       string
	Name            string
	Share           *smb2.Share
}

func (pipe *NamedPipe) Dialect() Dialect {
	if pipe == nil {
		return 0
	}
	if pipe.Session != nil {
		if dialect := pipe.Session.NegotiatedDialect(); dialect != 0 {
			return Dialect(dialect)
		}
	}
	if pipe.Dialer == nil {
		return 0
	}
	return Dialect(pipe.Dialer.Negotiator.SpecifiedDialect)
}

func (pipe *NamedPipe) SessionKey() []byte {
	if pipe == nil || pipe.Dialer == nil || pipe.Dialer.Initiator == nil {
		return nil
	}
	return pipe.Dialer.Initiator.SessionKey()
}

func (pipe *NamedPipe) ApplicationKey() []byte {
	if pipe == nil || pipe.Share == nil {
		return nil
	}
	return pipe.Share.ApplicationKey()
}

const (
	ErrNotActive        = "An instance of a named pipe cannot be found in the listening state"
	pipeOpenMode        = 0o666
	maxPipeOpenAttempts = 10
	pipeOpenRetryDelay  = 100 * time.Millisecond
)

func (pipe *NamedPipe) dial(ctx context.Context, addr string) (net.Conn, error) {
	if pipe.NetworkDialFunc != nil {
		return pipe.NetworkDialFunc(ctx, "tcp", addr)
	}
	d := &net.Dialer{Timeout: pipe.Timeout}
	return d.DialContext(ctx, "tcp", addr)
}

func (pipe *NamedPipe) Connect(ctx context.Context) error {
	if pipe == nil {
		return errors.New("smb2: named pipe is nil")
	}
	if pipe.Dialer == nil {
		return errors.New("smb2: dialer is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if init, ok := pipe.Dialer.Initiator.(*Initiator); ok && init != nil {
		init.setContext(ctx)
	}

	addr := net.JoinHostPort(pipe.Address, strconv.Itoa(pipe.Port))
	conn, err := pipe.dial(ctx, addr)
	if err != nil {
		return fmt.Errorf("dial smb server: %s: %w", addr, err)
	}

	session, err := pipe.Dialer.DialContext(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("open smb session: %w", err)
	}
	pipe.Session = session

	cleanup := true
	defer func() {
		if cleanup {
			_ = pipe.Close()
		}
	}()

	share, err := pipe.Session.Mount(pipe.ShareName)
	if err != nil {
		return fmt.Errorf("mount share: %w", err)
	}
	pipe.Share = share

	for attempt := 1; attempt <= maxPipeOpenAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("open file: %w", err)
		}
		pipe.File, err = pipe.Share.OpenFile(pipe.Name, os.O_RDWR, pipeOpenMode)
		if err == nil {
			cleanup = false
			return nil
		}
		if !strings.Contains(err.Error(), ErrNotActive) || attempt == maxPipeOpenAttempts {
			return fmt.Errorf("open file: %w", err)
		}
		if pipe.Logger != nil {
			pipe.Logger.Warn("open share file retrying", "pipe", pipe.Name, "attempt", attempt, "err", err)
		}
		timer := time.NewTimer(pipeOpenRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("open file: %w", ctx.Err())
		case <-timer.C:
		}
	}

	return fmt.Errorf("open file: %w", err)
}

func (pipe *NamedPipe) Close() error {
	if pipe == nil {
		return nil
	}
	var errs []error

	if pipe.File != nil {
		if err := pipe.File.Close(); err != nil {
			errs = append(errs, fmt.Errorf("close file: %w", err))
		}
	}
	if pipe.Share != nil {
		if err := pipe.Share.Umount(); err != nil {
			errs = append(errs, fmt.Errorf("unmount share: %w", err))
		}
	}
	if pipe.Session != nil {
		if err := pipe.Session.Logoff(); err != nil {
			errs = append(errs, fmt.Errorf("logoff session: %w", err))
		}
	}

	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	return nil
}
