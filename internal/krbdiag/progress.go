package krbdiag

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"

	"github.com/spf13/cobra"

	"github.com/otuschhoff/adbind/internal/diagoutput"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type diagnosticProgress struct {
	logger *logging.Logger
	ctx    context.Context
	cancel context.CancelFunc
	out    io.Writer
	direct *log.Logger
	client *log.Logger

	mu       sync.Mutex
	firstErr error
	sealed   bool
}

func newDiagnosticProgress(ctx context.Context, out io.Writer) (context.Context, *diagnosticProgress) {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	p := new(diagnosticProgress)
	p.ctx, p.cancel, p.out = ctx, cancel, out
	p.direct = log.New(p, "", log.LstdFlags)
	p.client = log.New(p, "KERBEROS-DIAG: ", log.LstdFlags)
	return runCtx, p
}

func runWithProgress(cmd *cobra.Command, logger *logging.Logger, run func(context.Context, *diagnosticProgress) (string, error)) error {
	ctx, progress := newDiagnosticProgress(cmd.Context(), cmd.ErrOrStderr())
	progress.logger = logger
	defer progress.cancel()
	report, err := run(ctx, progress)
	return finishDiagnosticCommand(cmd, report, progress.finish(err))
}

// Write serializes the two loggers, including renewal callbacks. The client
// logger discards Write errors, so record the first and cancel operation admission.
func (p *diagnosticProgress) Write(line []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.firstErr != nil {
		return 0, p.firstErr
	}
	if p.sealed {
		return 0, io.ErrClosedPipe
	}
	if err := diagoutput.WriteReport(p.ctx, p.out, string(line)); err != nil {
		p.firstErr = fmt.Errorf("write Kerberos diagnostic progress: %w", err)
		p.cancel()
		return 0, p.firstErr
	}
	return len(line), nil
}

func (p *diagnosticProgress) printf(format string, args ...any) error {
	const callDepth = 2
	if err := p.direct.Output(callDepth, fmt.Sprintf(format, args...)); err != nil {
		return fmt.Errorf("report Kerberos diagnostic progress: %w", err)
	}
	return nil
}

// finish runs after client destruction and other operation cleanup. It joins any
// admitted output and prevents late callbacks from touching the sink.
func (p *diagnosticProgress) finish(operationErr error) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sealed = true
	if p.firstErr == nil || errors.Is(operationErr, p.firstErr) {
		return operationErr
	}
	return errors.Join(operationErr, p.firstErr)
}
