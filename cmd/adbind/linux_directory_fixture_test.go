//go:build linux

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

var linuxDaemonBuild struct {
	sync.Once
	body []byte
	err  error
}

func buildLinuxDaemon(t *testing.T) string {
	t.Helper()
	// Cache immutable compiled bytes, never a writable executable or its owner.
	linuxDaemonBuild.Do(func() {
		binary := filepath.Join(privateFixtureDirectory(t), "adbind")
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		build := exec.CommandContext(ctx, "go", "build", "-o", binary, ".")
		if output, err := build.CombinedOutput(); err != nil {
			linuxDaemonBuild.err = fmt.Errorf("build shipped Linux daemon: %w\n%s", err, output)
			return
		}
		linuxDaemonBuild.body, linuxDaemonBuild.err = os.ReadFile(binary)
	})
	if linuxDaemonBuild.err != nil || len(linuxDaemonBuild.body) == 0 {
		t.Fatalf("build shipped Linux daemon: empty=%t error=%v", len(linuxDaemonBuild.body) == 0, linuxDaemonBuild.err)
	}
	binary := filepath.Join(privateFixtureDirectory(t), "adbind")
	if err := os.WriteFile(binary, linuxDaemonBuild.body, 0755); err != nil {
		t.Fatal(err)
	}
	return binary
}

type linuxDirectoryFixture struct {
	process  *linuxProcess
	upstream *ldaptest.Machine
	path     string
	state    string
	url      string
	observe  string
	http     *http.Client
}

func startLinuxDirectoryFixture(t *testing.T, binary, policy, cacheLimits string, handler func(*ber.Packet, string) []byte, flags ...string) *linuxDirectoryFixture {
	t.Helper()
	cfg, path := runtimeFixture(t, false, true)
	reserve := func() net.Listener {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		return listener
	}
	// Keep child endpoints owned while the synthetic KDC/LDAP peer allocates ports.
	ldapReservation, observeReservation := reserve(), reserve()
	ldapPort := ldapReservation.Addr().(*net.TCPAddr).Port
	cfg.Listeners.LDAP.Port = &ldapPort
	kt, err := keytab.Load(cfg.Kerberos.Keytab)
	if err != nil {
		t.Fatal(err)
	}
	upstream := ldaptest.StartMachine(t, kt, handler)
	caPath := filepath.Join(filepath.Dir(path), "ca.pem")
	if err := os.WriteFile(caPath, upstream.CAPEM, 0600); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(string(body), "\n") {
		switch {
		case strings.HasPrefix(line, "kerberos:"):
			lines = append(lines, fmt.Sprintf("kerberos: {keytab: '%s', principal: 'MACHINE$@EXAMPLE.TEST', kdc_override: '%s'}", cfg.Kerberos.Keytab, upstream.KDC))
		case strings.HasPrefix(line, "service_limits:"):
			lines = append(lines, "service_limits: {max_connections: 128, max_workers: 256, max_bytes: 536870912, shutdown_timeout: 2s, request_timeout: 3s, io_timeout: 3s}")
		case strings.HasPrefix(line, "  ldap:"):
			lines = append(lines, fmt.Sprintf("  ldap: {enabled: true, port: %d}", ldapPort))
		default:
			lines = append(lines, line)
		}
	}
	lines = append(lines, fmt.Sprintf("ldap: {server: '%s', tls_ca_file: '%s'}", upstream.URL, caPath),
		"ldap_proxy: "+policy)
	if cacheLimits != "" {
		lines = append(lines, "cache_limits: "+cacheLimits)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")), 0600); err != nil {
		t.Fatal(err)
	}
	f := &linuxDirectoryFixture{upstream: upstream, path: path, state: filepath.Join(filepath.Dir(path), "state"),
		url:     fmt.Sprintf("ldap://127.0.0.1:%d", *cfg.Listeners.LDAP.Port),
		observe: observeReservation.Addr().String(), http: &http.Client{Timeout: time.Second}}
	args := []string{"--config", path, "--state-directory", f.state, "--observe-addr", f.observe, "--no-ldap-auto-refresh"}
	t.Logf("shipped fixture LDAP=%s upstream=%s KDC=%s observe=%s", f.url, upstream.URL, upstream.KDC, f.observe)
	if err := ldapReservation.Close(); err != nil {
		t.Fatal(err)
	}
	if err := observeReservation.Close(); err != nil {
		t.Fatal(err)
	}
	f.process = launchLinuxProcess(t, binary, append(args, flags...), nil, "")
	waitLinux(t, func() bool { return f.snapshot(t).DirectoryReady }, "shipped protected directory readiness")
	return f
}

func (f *linuxDirectoryFixture) snapshot(t *testing.T) linuxRuntimeSnapshot {
	t.Helper()
	response, err := f.http.Get("http://" + f.observe + "/metrics")
	if err != nil {
		return linuxRuntimeSnapshot{}
	}
	defer response.Body.Close()
	var status struct {
		Runtime linuxRuntimeSnapshot `json:"runtime"`
	}
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	return status.Runtime
}

func (f *linuxDirectoryFixture) dial(t *testing.T) *ldap.Conn {
	t.Helper()
	conn, err := ldap.DialURL(f.url)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetTimeout(4 * time.Second)
	t.Cleanup(func() {
		if err := conn.Close(); err != nil {
			t.Error("close fixture LDAP client", err)
		}
	})
	return conn
}

func (f *linuxDirectoryFixture) replace(t *testing.T, from, to string) {
	t.Helper()
	generation := f.snapshot(t).Generation
	body, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	next := strings.ReplaceAll(string(body), from, to)
	if next == string(body) {
		t.Fatal("fixture replacement did not change its intended policy")
	}
	if err := os.WriteFile(f.path, []byte(next), 0600); err != nil {
		t.Fatal(err)
	}
	if err := f.process.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	waitLinux(t, func() bool {
		s := f.snapshot(t)
		return s.Generation > generation && s.DirectoryReady
	}, "shipped validated replacement")
}

func (f *linuxDirectoryFixture) startTLS(t *testing.T, conn *ldap.Conn) {
	t.Helper()
	public, err := os.ReadFile(filepath.Join(f.state, "ldap", "ldap-server.pem"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(public) {
		t.Fatal("fixture proxy identity could not be trusted")
	}
	if err := conn.StartTLS(&tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS12}); err != nil {
		t.Fatal(err)
	}
}
