package main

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

func TestDNSFinalReportCancelsOnFullPipe(t *testing.T) {
	t.Parallel()
	plan := lifecycle{
		joined: "example.test", trusted: "",
		bootstrap: []string{"127.0.0.1:53"}, domain: []string{"127.0.0.2:53"}, site: nil, trust: nil,
		domainAt: 0, siteAt: 0, trustAt: 0,
	}
	lookup := func(dns.ServerTierManager) lookupSRV {
		return func(context.Context, string) (string, []*net.SRV, error) {
			return "", []*net.SRV{{Target: "dc.example.test.", Port: 389, Priority: 0, Weight: 0}}, nil
		}
	}
	var baseline bytes.Buffer
	if err := plan.run(t.Context(), &baseline, lookup); err != nil {
		t.Fatal(err)
	}
	progress, ok := strings.CutSuffix(baseline.String(), successReport)
	if !ok {
		t.Fatal("baseline did not complete successfully")
	}
	r, w, filler := primeDNSReportPipe(t, len(progress))
	cause := errors.New("stop final dns report")
	ctx, cancel := context.WithTimeoutCause(t.Context(), 250*time.Millisecond, cause)
	defer cancel()
	err := plan.run(ctx, w, lookup)
	if err == nil || !errors.Is(err, cause) || !errors.Is(err, context.DeadlineExceeded) ||
		!strings.HasPrefix(err.Error(), "write DNS diagnostic output:") {
		t.Fatalf("expected deadline at final report, got %v", err)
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
		t.Fatalf("unexpected output after final report cancellation: bytes=%d error=%v", len(data), err)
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
	capacity, err := unix.FcntlInt(w.Fd(), unix.F_GETPIPE_SZ, 0)
	if err != nil || capacity <= progressBytes {
		t.Fatalf("pipe capacity=%d, progress=%d, err=%v", capacity, progressBytes, err)
	}
	filler := strings.Repeat("x", capacity-progressBytes)
	if _, err := io.WriteString(w, filler); err != nil {
		t.Fatal(err)
	}
	return r, w, filler
}
