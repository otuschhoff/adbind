package dnsdiag

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/otuschhoff/adbind/pkg/dns"
)

func TestDNSOutputCancelsOnFullPipe(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name        string
		blockAt     string
		stage       string
		wantLookups int
	}{
		{name: "bootstrap heading", blockAt: "\nStage 1:", stage: "Stage 1:", wantLookups: 0},
		{name: "bootstrap answer", blockAt: "   SRV ", stage: "Stage 1:", wantLookups: 1},
		{name: "domain heading", blockAt: "\nStage 2:", stage: "Stage 2:", wantLookups: 1},
		{name: "final report", blockAt: successReport, stage: "write DNS diagnostic output:", wantLookups: 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testDNSOutputCancellation(t, tt.blockAt, tt.stage, tt.wantLookups)
		})
	}
}

func testDNSOutputCancellation(t *testing.T, blockAt, stage string, wantLookups int) {
	t.Helper()
	plan := lifecycle{
		joined: "example.test", trusted: "",
		bootstrap: []string{"127.0.0.1:53"}, domain: []string{"127.0.0.2:53"}, site: nil, trust: nil,
		domainAt: 0, siteAt: 0, trustAt: 0,
	}
	var lookups int
	lookup := func(*dns.ServerTierManager) lookupSRV {
		return func(context.Context, string) (string, []*net.SRV, error) {
			lookups++
			return "", []*net.SRV{{Target: "dc.example.test.", Port: 389, Priority: 0, Weight: 0}}, nil
		}
	}
	var baseline bytes.Buffer
	if err := plan.run(t.Context(), &baseline, lookup); err != nil {
		t.Fatal(err)
	}
	progress, _, ok := strings.Cut(baseline.String(), blockAt)
	if !ok {
		t.Fatalf("healthy output is missing %q", blockAt)
	}
	r, w, filler := primeDNSReportPipe(t, len(progress))
	// Guard the regression itself: the old synchronous write must eventually
	// return, but must be distinguishable from canceling the private handle.
	if err := w.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	lookups = 0
	cause := errors.New("stop dns output")
	ctx, cancel := context.WithTimeoutCause(t.Context(), 250*time.Millisecond, cause)
	defer cancel()
	err := plan.run(ctx, w, lookup)
	if !errors.Is(err, cause) || !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected command cancellation, not inherited writer deadline: %v", err)
	}
	if err == nil || !strings.HasPrefix(err.Error(), stage) || lookups != wantLookups {
		t.Fatalf("expected %q and %d lookups; got %v and %d", stage, wantLookups, err, lookups)
	}
	checkDNSReportProgress(t, r, w, filler+progress)
}

func checkDNSReportProgress(t *testing.T, r, w *os.File, want string) {
	t.Helper()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(r)
	if err != nil || string(data) != want {
		t.Fatalf("unexpected output after cancellation: bytes=%d error=%v", len(data), err)
	}
}

func primeDNSReportPipe(t *testing.T, progressBytes int) (*os.File, *os.File, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, f := range []*os.File{r, w} {
			if err := f.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
				t.Error(err)
			}
		}
	})
	capacity := dnsReportPipeCapacity(t, w)
	if capacity <= progressBytes {
		t.Fatalf("pipe capacity=%d, progress=%d", capacity, progressBytes)
	}
	filler := strings.Repeat("x", capacity-progressBytes)
	if _, err := io.WriteString(w, filler); err != nil {
		t.Fatal(err)
	}
	return r, w, filler
}

func dnsReportPipeCapacity(t *testing.T, w *os.File) int {
	t.Helper()
	raw, err := w.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var capacity int
	var sizeErr error
	if err := raw.Control(func(fd uintptr) { capacity, sizeErr = unix.FcntlInt(fd, unix.F_GETPIPE_SZ, 0) }); err != nil {
		t.Fatal(err)
	}
	if sizeErr != nil {
		t.Fatal(sizeErr)
	}
	return capacity
}
