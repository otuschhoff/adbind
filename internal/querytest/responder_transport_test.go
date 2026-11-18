package querytest_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/sssdquery"
	"github.com/otuschhoff/adbind/pkg/winbindquery"
)

func TestNativeResponderTransportParity(t *testing.T) {
	t.Parallel()
	const ioTimeout = 2 * time.Second
	limits := netutil.Limits{IOTimeout: ioTimeout}
	borrow := func(context.Context, func(context.Context, *identityquery.Service) error) error {
		t.Error("version exchange borrowed a provider")
		return errors.New("unexpected provider borrow")
	}
	win, err := winbindquery.New("debian12-amd64", borrow, limits)
	if err != nil {
		t.Fatal(err)
	}
	sssd, err := sssdquery.New("debian12-amd64", borrow, limits)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := protocol.NativeWinbindProfileByID("debian12-amd64")
	if err != nil {
		t.Fatal(err)
	}
	const nativeRequestSize = 2136
	if profile.RequestSize() != nativeRequestSize {
		t.Fatal("unexpected Winbind request size")
	}
	winFrame := make([]byte, nativeRequestSize) // command zero: INTERFACE_VERSION
	binary.LittleEndian.PutUint32(winFrame, nativeRequestSize)
	sssdFrame, err := protocol.MarshalSSSDResponse(1, 0, make([]byte, 4))
	if err != nil {
		t.Fatal(err)
	}
	for _, adapter := range []struct {
		name, diagnostic string
		serve            func(context.Context, net.Conn) error
		frame            []byte
	}{
		{name: "winbind", diagnostic: "native winbind", serve: win.Serve, frame: winFrame},
		{name: "sssd", diagnostic: "SSSD NSS", serve: sssd.Serve, frame: sssdFrame},
	} {
		t.Run(adapter.name, func(t *testing.T) {
			injected := errors.New("injected transport error")
			for _, trial := range []struct {
				name, failAt, prefix string
				want                 error
				steps                []string
			}{
				{name: "clean EOF", steps: []string{"read deadline"}},
				{name: "two requests", steps: []string{
					"read deadline", "write deadline", "write", "read deadline", "write deadline", "write", "read deadline",
				}},
				{name: "read deadline", failAt: "read deadline", want: injected, steps: []string{"read deadline"}},
				{name: "write deadline", failAt: "write deadline", want: injected, steps: []string{"read deadline", "write deadline"}},
				{name: "partial read", prefix: "framing", want: io.ErrUnexpectedEOF, steps: []string{"read deadline"}},
				{name: "write error", failAt: "write", prefix: "response", want: injected, steps: []string{"read deadline", "write deadline", "write"}},
				{name: "short write", prefix: "response", want: io.ErrShortWrite, steps: []string{"read deadline", "write deadline", "write"}},
				{name: "canceled write", steps: []string{"read deadline", "write deadline", "write"}},
			} {
				t.Run(trial.name, func(t *testing.T) {
					input := adapter.frame
					switch trial.name {
					case "clean EOF":
						input = nil
					case "partial read":
						input = input[:1]
					case "two requests":
						input = bytes.Repeat(input, 2)
					}
					conn := &transportScript{
						input: bytes.NewReader(input), failAt: trial.failAt, err: injected,
						shortWrite: trial.name == "short write", timeout: ioTimeout, t: t,
						closed: make(chan struct{}),
					}
					ctx := t.Context()
					if trial.name == "canceled write" {
						var cancel context.CancelFunc
						ctx, cancel = context.WithCancel(ctx)
						defer cancel()
						conn.cancelWrite = cancel
					}
					err := adapter.serve(ctx, conn)
					if !errors.Is(err, trial.want) || !slices.Equal(conn.steps, trial.steps) {
						t.Fatalf("error=%v; operations=%v, want %v", err, conn.steps, trial.steps)
					}
					if trial.prefix != "" && err.Error() != adapter.diagnostic+" "+trial.prefix+": "+trial.want.Error() {
						t.Fatalf("unexpected transport diagnostic: %v", err)
					}
					select {
					case <-conn.closed:
						if conn.cancelWrite == nil {
							t.Fatal("responder closed a borrowed connection on normal return")
						}
					default:
						if conn.cancelWrite != nil {
							t.Fatal("canceling the write did not close the connection")
						}
					}
				})
			}
		})
	}
}

type transportScript struct {
	net.Conn
	t           *testing.T
	input       *bytes.Reader
	failAt      string
	err         error
	shortWrite  bool
	cancelWrite context.CancelFunc
	closed      chan struct{}
	timeout     time.Duration
	steps       []string
}

func (c *transportScript) Read(p []byte) (int, error) { return c.input.Read(p) }

func (c *transportScript) Close() error {
	close(c.closed)
	return nil
}

func (c *transportScript) SetReadDeadline(deadline time.Time) error {
	return c.setDeadline("read deadline", deadline)
}

func (c *transportScript) SetWriteDeadline(deadline time.Time) error {
	return c.setDeadline("write deadline", deadline)
}

func (c *transportScript) setDeadline(step string, deadline time.Time) error {
	c.t.Helper()
	if remaining := time.Until(deadline); remaining <= 0 || remaining > c.timeout {
		c.t.Fatalf("%s: unexpected deadline %v away", step, remaining)
	}
	return c.record(step)
}

func (c *transportScript) Write(p []byte) (int, error) {
	if err := c.record("write"); err != nil {
		return 0, err
	}
	if c.cancelWrite != nil {
		c.cancelWrite()
		select {
		case <-c.closed:
			return 0, net.ErrClosed
		case <-time.After(5 * time.Second):
			c.t.Error("connection close did not unblock the write")
			return 0, c.err
		}
	}
	if c.shortWrite {
		return len(p) - 1, nil
	}
	return len(p), nil
}

func (c *transportScript) record(step string) error {
	c.steps = append(c.steps, step)
	if step == c.failAt {
		return c.err
	}
	return nil
}
