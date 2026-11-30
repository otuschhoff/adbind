package windowsinstall

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func qualifyNativeDegradedReadiness(t *testing.T, original Options) {
	t.Helper()
	t.Run("responsive-degraded-and-require-ready-deadline", func(t *testing.T) {
		blocked, err := net.Listen("tcp", "127.0.0.1:10389")
		if err != nil {
			t.Fatal("cannot reserve isolated LDAP conflict fixture", err)
		}
		defer checkFixtureClose(t, "close readiness fixture listener", blocked.Close)
		opts := original
		opts.Name, opts.RequireReady = nativeName(t), false
		paths, err := instancePaths(opts.Name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { nativeCleanup(t, opts.Name) })
		result, err := enableNative(t.Context(), nil, opts, paths, nil)
		if err != nil || result.Status == nil || !result.Status.CredentialsVerified ||
			result.Status.ProcessState != "running" || result.Status.Readiness != "degraded" {
			t.Fatal("default enable did not return responsive verified degraded state", err)
		}
		before := captureNativeInstallation(t, opts.Name, paths)
		opts.RequireReady, opts.Keytab, opts.Timeout = true, "", 5*time.Second
		_, err = enableNative(t.Context(), nil, opts, paths, nil)
		var incomplete *RollbackError
		if !errors.Is(err, context.DeadlineExceeded) || errors.As(err, &incomplete) {
			t.Fatal("require-ready did not time out and fully restore prior state", err)
		}
		assertNativeInstallation(t, before, captureNativeInstallation(t, opts.Name, paths))
	})
}
