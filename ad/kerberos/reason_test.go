//go:build linux

package kerberos

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/ad/observe"
)

func TestCCacheObserveErrorReasons(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err  error
		want string
	}{
		{ErrCCacheConflict, "conflict"},
		{ErrCCacheUnsafe, "unsafe_path"},
		{os.ErrPermission, "permission_denied"},
		{ErrCCachePrincipalMismatch, "principal_mismatch"},
		{ErrCCacheUnsupported, "unsupported_cache"},
		{ErrCCacheInvalid, "invalid_cache"},
		{ErrCCachePublish, "publish_failed"},
		{ErrCCacheIntegrity, "publish_failed"},
		{observe.WithReason(ErrCCachePublish, "permission_denied"), "permission_denied"},
		{errors.New("secret-path /tmp/alice"), ""},
	} {
		got := observe.Reason(ccacheObserveError(tc.err))
		if got != tc.want {
			t.Errorf("Reason(ccacheObserveError(%v)) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestCCacheWriteBackFailureSurfacesRedactedReasonAndWarnLevel(t *testing.T) {
	owner, _ := passwordFixture(t)
	lease := acquireCacheTestLease(t, owner)
	path := filepath.Join(privateCacheTestDir(t), "cache")
	if err := lease.SaveTGT(t.Context(), path); err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	var writeBackEvents []observe.Event
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	fileOwner := sourceOwner(t, Options{
		Source:          SourceCCache,
		CCache:          path,
		CCacheWriteBack: true,
		KDCProvider:     owner.options.KDCProvider,
		DialContext:     owner.options.DialContext,
		Hooks: observe.Hooks{
			Logger: logger,
			Observe: func(_ context.Context, event observe.Event) {
				if event.Operation == "ccache_write_back" {
					writeBackEvents = append(writeBackEvents, event)
				}
			},
		},
	})
	fileLease := acquireCacheTestLease(t, fileOwner)

	// Make the cache file group-readable so write-back refuses it as unsafe_path.
	if err := os.Chmod(path, 0o644); err != nil { // #nosec G302 -- Intentionally test unsafe group-readable ccache permissions.
		t.Fatal(err)
	}
	if _, err := fileLease.ServiceTicket(t.Context(), "ldap/unsafe.example.test"); err != nil {
		t.Fatalf("non-fatal write-back failure should not fail ServiceTicket: %v", err)
	}

	if len(writeBackEvents) != 1 {
		t.Fatalf("expected 1 ccache_write_back event, got %d", len(writeBackEvents))
	}
	if writeBackEvents[0].Outcome != observe.Failed || writeBackEvents[0].Reason != "unsafe_path" {
		t.Fatalf("expected failed/unsafe_path, got %+v", writeBackEvents[0])
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "operation=ccache_write_back") ||
		!strings.Contains(logs, "reason=unsafe_path") ||
		!strings.Contains(logs, "level=WARN") ||
		!strings.Contains(logs, "component=kerberos") {
		t.Fatalf("missing expected ccache_write_back WARN log:\n%s", logs)
	}
	if strings.Contains(logs, path) {
		t.Fatalf("ccache_write_back log leaked raw file path:\n%s", logs)
	}
}
