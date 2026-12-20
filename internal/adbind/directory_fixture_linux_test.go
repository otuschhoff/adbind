//go:build linux

package adbind

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"debug/buildinfo"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	"github.com/otuschhoff/adbind/internal/ldaptest"
	"github.com/otuschhoff/adbind/internal/nettest"
	"github.com/otuschhoff/gokrb5/v9/keytab"
	"github.com/otuschhoff/ldap/v3"
)

var linuxDaemonBuild struct {
	sync.Once
	body []byte
	err  error
}

func buildLinuxDaemon(t testing.TB) string {
	t.Helper()
	// Cache immutable compiled bytes, never a writable executable or its owner.
	linuxDaemonBuild.Do(func() {
		root := openLinuxFixtureRoot(t, privateFixtureDirectory(t))
		binary := filepath.Join(root.Name(), "adbind")
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		const daemonPackage = "github.com/otuschhoff/adbind/cmd/adbind"
		build := exec.CommandContext(ctx, "go", "install", daemonPackage)
		build.Env = append(os.Environ(), "GOBIN="+root.Name())
		if output, err := build.CombinedOutput(); err != nil {
			linuxDaemonBuild.err = fmt.Errorf("build shipped Linux daemon: %w\n%s", err, output)
			return
		}
		info, err := buildinfo.ReadFile(binary)
		if err != nil {
			linuxDaemonBuild.err = fmt.Errorf("identify shipped Linux daemon: %w", err)
			return
		}
		if info.Path != daemonPackage {
			linuxDaemonBuild.err = fmt.Errorf("shipped Linux daemon package is %q, want %q", info.Path, daemonPackage)
			return
		}
		linuxDaemonBuild.body, linuxDaemonBuild.err = root.ReadFile("adbind")
	})
	if linuxDaemonBuild.err != nil || len(linuxDaemonBuild.body) == 0 {
		t.Fatalf("build shipped Linux daemon: empty=%t error=%v", len(linuxDaemonBuild.body) == 0, linuxDaemonBuild.err)
	}
	binary := filepath.Join(privateFixtureDirectory(t), "adbind")
	if err := publishLinuxDaemon(binary, linuxDaemonBuild.body); err != nil {
		t.Fatal(err)
	}
	return binary
}

func publishLinuxDaemon(binary string, body []byte) error {
	// CLOEXEC closes at exec, not fork. Exclude child creation until the
	// executable's writable descriptor has closed, so no child inherits it.
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	root, err := os.OpenRoot(filepath.Dir(binary))
	if err != nil {
		return fmt.Errorf("open executable publication directory: %w", err)
	}
	writeErr := root.WriteFile(filepath.Base(binary), body, 0o700)
	return errors.Join(writeErr, root.Close())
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

type linuxChildReservations struct {
	sockets []io.Closer
	release func()
}

func newLinuxChildReservations(t testing.TB) *linuxChildReservations {
	t.Helper()
	owner := &linuxChildReservations{}
	// CLOEXEC does not prevent an unrelated fork from retaining a reservation
	// during the owner's release/startup handoff.
	syscall.ForkLock.RLock()
	owner.release = sync.OnceFunc(func() {
		defer syscall.ForkLock.RUnlock()
		for _, socket := range owner.sockets {
			if err := socket.Close(); err != nil {
				t.Error(err)
			}
		}
	})
	t.Cleanup(owner.release)
	return owner
}

func reserveLinuxChildEndpoints(t testing.TB) (net.Listener, net.Listener, func()) {
	t.Helper()
	owner := newLinuxChildReservations(t)
	reserved := false
	defer func() {
		if !reserved {
			owner.release()
		}
	}()
	ldap := nettest.ListenIsolatedTCP(t)
	owner.sockets = append(owner.sockets, ldap)
	observe := nettest.ListenIsolatedTCP(t)
	owner.sockets = append(owner.sockets, observe)
	reserved = true
	return ldap, observe, owner.release
}

type linuxChildPair struct {
	tcp net.Listener
	udp *net.UDPConn
}

func reserveLinuxChildProxyEndpoints(t testing.TB) (map[string]linuxChildPair, func()) {
	t.Helper()
	owner := newLinuxChildReservations(t)
	pairs := make(map[string]linuxChildPair)
	reserved := false
	defer func() {
		if !reserved {
			owner.release()
		}
	}()
	for _, name := range []string{"dns", "kerberos", "observe"} {
		tcp, udp := nettest.ListenIsolatedPair(t)
		owner.sockets = append(owner.sockets, tcp, udp)
		pairs[name] = linuxChildPair{tcp, udp}
	}
	reserved = true
	return pairs, owner.release
}

func startLinuxDirectoryFixture(t testing.TB, binary, policy, cacheLimits string, handler func(*ber.Packet, string) []byte, flags ...string) *linuxDirectoryFixture {
	t.Helper()
	cfg, path := runtimeFixture(t, false, true)
	root := openLinuxFixtureRoot(t, filepath.Dir(path))
	name := filepath.Base(path)
	// Keep child endpoints owned while the synthetic KDC/LDAP peer allocates ports.
	ldapReservation, observeReservation, releaseReservations := reserveLinuxChildEndpoints(t)
	ldapAddress, ok := ldapReservation.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatal("LDAP reservation has unexpected address type")
	}
	ldapPort := ldapAddress.Port
	ldapHost := ldapAddress.IP.String()
	cfg.Listeners.LDAP.Port = &ldapPort
	cfg.Listeners.LDAP.Address = ldapHost
	kt, err := keytab.Load(cfg.Kerberos.Keytab)
	if err != nil {
		t.Fatal(err)
	}

	upstream := ldaptest.StartMachine(nil, t, kt, handler)
	caPath := filepath.Join(filepath.Dir(path), "ca.pem")
	if writeFileErr := root.WriteFile("ca.pem", upstream.CAPEM, 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	body, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, line := range strings.Split(string(body), "\n") {
		switch {
		case strings.HasPrefix(line, "kerberos:"):
			lines = append(lines, fmt.Sprintf("kerberos: {keytab: '%s', principal: 'MACHINE$@EXAMPLE.TEST', kdc_override: '%s'}", cfg.Kerberos.Keytab, upstream.KDC))
		case strings.HasPrefix(line, "service_limits:"):
			lines = append(lines, "service_limits: {max_connections: 128, max_workers: 256, max_bytes: 536870912, shutdown_timeout: 5s, request_timeout: 3s, io_timeout: 3s}")
		case strings.HasPrefix(line, "  ldap:"):
			lines = append(lines, fmt.Sprintf("  ldap: {enabled: true, address: '%s', port: %d}", ldapHost, ldapPort))
		default:
			lines = append(lines, line)
		}
	}
	lines = append(lines, fmt.Sprintf("ldap: {server: '%s', tls_ca_file: '%s'}", upstream.URL, caPath),
		"ldap_proxy: "+policy)
	if cacheLimits != "" {
		lines = append(lines, "cache_limits: "+cacheLimits)
	}
	if err := root.WriteFile(name, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	observeAddress := observeReservation.Addr().String()
	f := &linuxDirectoryFixture{
		upstream: upstream, path: path, state: filepath.Join(root.Name(), "state"),
		url:     "ldap://" + ldapReservation.Addr().String(),
		observe: observeAddress,
	}
	f.http = newLinuxMetricsClient(t, f.observe, time.Second)
	args := []string{"--config", path, "--state-directory", f.state, "--observe-addr", f.observe, "--no-ldap-auto-refresh"}
	t.Logf("shipped fixture LDAP=%s upstream=%s KDC=%s observe=%s", f.url, upstream.URL, upstream.KDC, f.observe)
	releaseReservations()
	f.process = launchLinuxProcess(t, binary, append(args, flags...), nil, "")
	waitLinux(t, func() bool { return f.ready(t) }, "shipped protected directory and listener readiness")
	// Initial metadata scans can invalidate authority after the endpoint becomes ready.
	waitLinux(t, func() bool {
		body, err := os.ReadFile(f.process.output)
		if err != nil {
			t.Fatal(err)
		}
		output := string(body)
		return strings.Contains(output, "Initial trust domain scan completed (domain=example.test)") &&
			strings.Contains(output, "Initial DC lookup scan completed (domain=example.test)") &&
			strings.Contains(output, "Initial domain info scan completed (domain=example.test)")
	}, "initial metadata scans before protected-directory operations")
	return f
}

func newLinuxMetricsClient(t testing.TB, address string, timeout time.Duration) *http.Client {
	t.Helper()
	dialer := &net.Dialer{}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		},
	}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (f *linuxDirectoryFixture) snapshot(t testing.TB) linuxRuntimeSnapshot {
	t.Helper()
	response, err := f.http.Get("http://localhost/metrics")
	if err != nil {
		return linuxRuntimeSnapshot{}
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close response body: %v", err)
		}
	}()
	var status struct {
		Runtime linuxRuntimeSnapshot `json:"runtime"`
	}
	if err := json.NewDecoder(response.Body).Decode(&status); err != nil {
		t.Fatal(err)
	}
	return status.Runtime
}

func (f *linuxDirectoryFixture) dial(t testing.TB) *ldap.Conn {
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

func (f *linuxDirectoryFixture) ready(t testing.TB) bool {
	t.Helper()
	status := f.snapshot(t)
	if !status.DirectoryReady {
		return false
	}
	for _, endpoint := range status.Listeners.Endpoints {
		if endpoint.Service == "ldap" && endpoint.Transport == "tcp" {
			if err := fixtureBindFailure(true, endpoint.ErrorCode, endpoint.Error); err != nil {
				t.Fatal("shipped LDAP listener startup", err)
			}
			return endpoint.State == "bound"
		}
	}
	return false
}

func (f *linuxDirectoryFixture) replace(t testing.TB, from, to string) {
	t.Helper()
	generation := f.snapshot(t).Generation
	root := openLinuxFixtureRoot(t, filepath.Dir(f.path))
	name := filepath.Base(f.path)
	body, err := root.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	next := strings.ReplaceAll(string(body), from, to)
	if next == string(body) {
		t.Fatal("fixture replacement did not change its intended policy")
	}
	if err := root.WriteFile(name, []byte(next), 0o600); err != nil {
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
	root := openLinuxFixtureRoot(t, f.state)
	public, err := root.ReadFile("ldap/ldap-server.pem")
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(public) {
		t.Fatal("fixture proxy identity could not be trusted")
	}
	host, _, err := net.SplitHostPort(strings.TrimPrefix(f.url, "ldap://"))
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.StartTLS(&tls.Config{RootCAs: roots, ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
		t.Fatal(err)
	}
}
