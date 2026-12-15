package dnsdiag

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/internal/diagoutput"
)

func diagnosticExitCode(ctx context.Context, cmd *cobra.Command) int {
	if err := cmd.ExecuteContext(ctx); err != nil {
		diagoutput.PrintError(ctx, cmd.ErrOrStderr(), err)
		return 1
	}
	return 0
}

func diagnosticFixtureConfig(domain string) string {
	body := "domain:\n  dns_domain: " + domain + "\n"
	if runtime.GOOS == "windows" {
		return "runtime: {profile: windows_proxy}\n" + body
	}
	return body
}

func testConfig(t *testing.T) string {
	t.Helper()
	return writeTestConfig(t, diagnosticFixtureConfig("home.test"))
}

func writeTestConfig(t *testing.T, data string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCommandConfigRejection(t *testing.T) {
	t.Parallel()

	invalidDomainError := "domain.dns_domain: invalid DNS domain"
	if runtime.GOOS == "windows" {
		// The proxy profile validates DNS labels before the diagnostic sees them.
		invalidDomainError = "invalid diagnostic configuration: domain.dns_domain has an invalid DNS label"
	}
	for _, tt := range []struct {
		name string
		path func(*testing.T) string
		want string
	}{
		{name: "missing", path: func(t *testing.T) string {
			return filepath.Join(t.TempDir(), "missing.yaml")
		}, want: "read diagnostic configuration"},
		{name: "directory", path: (*testing.T).TempDir, want: "read diagnostic configuration"},
		{name: "oversized", path: func(t *testing.T) string {
			body := diagnosticFixtureConfig("home.test")
			return writeTestConfig(t, body+strings.Repeat(" ", 1<<20+1-len(body)))
		}, want: "read diagnostic configuration"},
		{name: "malformed YAML", path: func(t *testing.T) string {
			return writeTestConfig(t, "domain: [PRIVATE_YAML_FIXTURE\n")
		}, want: "invalid diagnostic configuration"},
		{name: "invalid joined domain", path: func(t *testing.T) string {
			return writeTestConfig(t, diagnosticFixtureConfig("bad..test"))
		}, want: invalidDomainError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			peer := listenUDP(t)
			loads := 0
			cmd := newDiagnosticCommand(nil, func() []string {
				loads++
				return []string{peer.LocalAddr().String()}
			})
			cmd.SetArgs([]string{"live-test", "-c", tt.path(t), "--all-dc", peer.LocalAddr().String()})
			var out, stderr bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&stderr)
			code := diagnosticExitCode(t.Context(), cmd)
			if code != 1 || loads != 0 || out.Len() != 0 {
				t.Fatalf("exit=%d, OS DNS loads=%d, stdout=%q, stderr=%q", code, loads, &out, &stderr)
			}
			if !strings.HasPrefix(stderr.String(), tt.want) ||
				strings.Contains(stderr.String(), "PRIVATE_YAML_FIXTURE") {
				t.Fatalf("wrong or unsanitized diagnostic: %q", &stderr)
			}
			checkNoDNSDatagrams(t, peer)
		})
	}
}

func TestCommandSystemDNSRejection(t *testing.T) {
	t.Parallel()

	for _, canceled := range []bool{false, true} {
		name, want := "too many endpoints", "too many system DNS servers"
		if canceled {
			name, want = "canceled during discovery", "DNS diagnostic canceled"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			peer := listenUDP(t)
			servers := []string{peer.LocalAddr().String()}
			if !canceled {
				for range maxDiagnosticServers {
					servers = append(servers, listenUDP(t).LocalAddr().String())
				}
			}
			loads := 0
			cmd := newDiagnosticCommand(nil, func() []string {
				loads++
				if canceled {
					cancel(errors.New("stop system DNS fixture"))
					return []string{peer.LocalAddr().String()}
				}
				return servers
			})
			cmd.SetArgs([]string{"live-test", "-c", testConfig(t), "--all-dc", peer.LocalAddr().String()})
			var out, stderr bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&stderr)
			code := diagnosticExitCode(ctx, cmd)
			if code != 1 || loads != 1 || out.Len() != 0 || !strings.HasPrefix(stderr.String(), want) {
				t.Fatalf("exit=%d, OS DNS loads=%d, stdout=%q, stderr=%q", code, loads, &out, &stderr)
			}
			if canceled && !strings.Contains(stderr.String(), "stop system DNS fixture") {
				t.Fatalf("lost cancellation cause: %q", &stderr)
			}
			checkNoDNSDatagrams(t, peer)
		})
	}
}

func TestCommandAdmission(t *testing.T) {
	t.Parallel()
	custom := errors.New("stop before config")
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{name: "pre canceled", want: custom.Error()},
		{name: "no system dns", want: "no usable system DNS servers"},
		{name: "empty explicit bootstrap", args: []string{"--bootstrap-dns="}, want: "--bootstrap-dns:"},
		{name: "bad delay", args: []string{"--dc-delay-ms=-1"}, want: "nonnegative"},
		{name: "overflowing delay", args: []string{"--dc-delay-ms=9223372036854775807"}, want: "representable"},
		{name: "hostname would need external dns", args: []string{"--bootstrap-dns=dc.home.test"}, want: "IP endpoint"},
		{name: "empty trust list", args: []string{"--trust-dom=other.test"}, want: "--trust-dom-all-dc:"},
		{name: "same trust domain", args: []string{"--trust-dom=HOME.TEST.", "--trust-dom-all-dc=192.0.2.3"}, want: "must differ"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := testConfig(t)
			ctx, cancel := context.WithCancelCause(t.Context())
			defer cancel(nil)
			if tt.name == "pre canceled" {
				path = filepath.Join(t.TempDir(), "must-not-read")
				cancel(custom)
			}
			loads := 0
			cmd := newDiagnosticCommand(nil, func() []string { loads++; return []string{"0.0.0.0", "not-an-address"} })
			cmd.SetArgs(append([]string{"live-test", "-c", path, "--all-dc=192.0.2.1"}, tt.args...))
			var out, stderr bytes.Buffer
			cmd.SetOut(&out)
			cmd.SetErr(&stderr)
			if code := diagnosticExitCode(ctx, cmd); code != 1 || !strings.Contains(stderr.String(), tt.want) || out.Len() != 0 {
				t.Fatalf("got exit %d, stdout %q, stderr %q", code, &out, &stderr)
			}
			if (loads != 0) != (tt.name == "no system dns") {
				t.Fatalf("unexpected OS DNS discovery count: %d", loads)
			}
		})
	}
}

type diagnosticProbe struct {
	peer  *net.UDPConn
	query string
}

func TestCommandStageFailures(t *testing.T) {
	t.Parallel()

	const unavailable = "no usable SRV records"
	for _, tt := range []struct {
		name       string
		stage      int
		want       string
		unusable   bool
		shortFinal bool
	}{
		{name: "bootstrap NXDOMAIN", stage: 1, want: "no such host"},
		{name: "domain DC NXDOMAIN", stage: 2, want: "no such host"},
		{name: "site SRV unavailable", stage: 3, want: unavailable, unusable: true},
		{name: "trusted before discovery NXDOMAIN", stage: 4, want: "no such host"},
		{name: "trusted DC NXDOMAIN", stage: 5, want: "no such host"},
		{name: "short final report", shortFinal: true, want: "short write"},
		{name: "system bootstrap and child trust success"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			bootstrap, domain, trust := listenUDP(t), listenUDP(t), listenUDP(t)
			systemSuccess := tt.want == ""
			trusted, beforeTrust := "other.test", bootstrap
			if systemSuccess {
				trusted, beforeTrust = "child.home.test", domain
			}
			probes := []diagnosticProbe{
				{peer: bootstrap, query: srvName("_ldap", "home.test")},
				{peer: domain, query: srvName("_ldap", "home.test")},
				{peer: domain, query: srvName("_kerberos", "home.test")},
				{peer: beforeTrust, query: srvName("_ldap", trusted)},
				{peer: trust, query: srvName("_ldap", trusted)},
			}
			if tt.stage > 0 {
				probes = probes[:tt.stage]
			}

			// A site endpoint is metadata only and must never receive a query.
			site := listenUDP(t)
			loads := 0
			cmd := newDiagnosticCommand(nil, func() []string {
				loads++
				return []string{"invalid", bootstrap.LocalAddr().String(), bootstrap.LocalAddr().String()}
			})
			configText := diagnosticFixtureConfig("home.test")
			if systemSuccess {
				configText += strings.Repeat(" ", 1<<20-len(configText))
			}
			args := []string{
				"live-test", "-c", writeTestConfig(t, configText), "--all-dc", domain.LocalAddr().String(),
				"--pref-dc", site.LocalAddr().String(), "--trust-dom", trusted,
				"--trust-dom-all-dc", trust.LocalAddr().String(),
				"--dc-delay-ms=0", "--pref-dc-delay-ms=0", "--trust-dom-delay-ms=0",
			}
			if !systemSuccess {
				args = append(args, "--bootstrap-dns", bootstrap.LocalAddr().String())
			}
			cmd.SetArgs(args)
			var out, stderr bytes.Buffer
			attempts := 0
			cmd.SetOut(diagnosticWriter(func(data []byte) (int, error) {
				if tt.shortFinal && string(data) == successReport {
					attempts++
					return 0, nil
				}
				return out.Write(data)
			}))
			cmd.SetErr(&stderr)
			done := make(chan error, 1)
			go func() {
				done <- serveDiagnosticProbes(probes, tt.stage > 0, tt.unusable)
			}()
			code := diagnosticExitCode(t.Context(), cmd)
			if err := <-done; err != nil {
				t.Fatalf("private DNS peer: %v; status=%d stdout=%q stderr=%q", err, code, &out, &stderr)
			}
			checkDiagnosticOutcome(t, &out, &stderr, code, tt.stage, tt.want)
			if tt.stage > 0 && !strings.Contains(stderr.String(), "lookup SRV "+probes[tt.stage-1].query+":") {
				t.Fatalf("diagnostic lost the failing query: %q", &stderr)
			}
			if loads != intForBool(systemSuccess) || attempts != intForBool(tt.shortFinal) {
				t.Fatalf("system DNS loads=%d, failed final writes=%d", loads, attempts)
			}
			for _, peer := range []*net.UDPConn{bootstrap, domain, trust, site} {
				checkNoDNSDatagrams(t, peer)
			}
		})
	}
}

func intForBool(b bool) int {
	if b {
		return 1
	}
	return 0
}

func serveDiagnosticProbes(probes []diagnosticProbe, fail, unusable bool) error {
	for i, probe := range probes {
		err := replySRV(probe.peer, probe.query, func(msg *dnsmessage.Message) {
			switch {
			case !fail || i+1 != len(probes):
				setSRVAnswer(msg, "dc.home.test.")
			case unusable:
				setSRVAnswer(msg, ".")
			default:
				msg.Authoritative = true
				msg.RCode = dnsmessage.RCodeNameError
				msg.Authorities = []dnsmessage.Resource{{
					Header: dnsmessage.ResourceHeader{
						Name:  dnsmessage.MustNewName("test."),
						Type:  dnsmessage.TypeSOA,
						Class: dnsmessage.ClassINET,
						TTL:   60,
					},
					Body: &dnsmessage.SOAResource{
						NS:     dnsmessage.MustNewName("ns.test."),
						MBox:   dnsmessage.MustNewName("hostmaster.test."),
						MinTTL: 60,
					},
				}}
			}
		})
		if err != nil {
			return fmt.Errorf("probe %d (%s): %w", i+1, probe.query, err)
		}
	}
	return nil
}

func checkDiagnosticOutcome(t *testing.T, out, stderr *bytes.Buffer, code, stage int, want string) {
	t.Helper()
	if want == "" {
		if code != 0 || stderr.Len() != 0 ||
			strings.Count(out.String(), "   SRV ") != 5 || !strings.HasSuffix(out.String(), successReport) {
			t.Fatalf("expected success: status=%d stdout=%q stderr=%q", code, out, stderr)
		}
		return
	}
	if code != 1 || strings.Contains(out.String(), successReport) || !strings.Contains(stderr.String(), want) {
		t.Fatalf("expected %q failure: status=%d stdout=%q stderr=%q", want, code, out, stderr)
	}
	if stage == 0 {
		if !strings.HasPrefix(stderr.String(), "write DNS diagnostic output:") ||
			strings.Count(out.String(), "   SRV ") != 5 {
			t.Fatalf("expected all five stages before output failure: stdout=%q stderr=%q", out, stderr)
		}
		return
	}
	if !strings.HasPrefix(stderr.String(), fmt.Sprintf("Stage %d:", stage)) ||
		strings.Count(out.String(), "\nStage ") != stage ||
		strings.Count(out.String(), "   SRV ") != stage-1 {
		t.Fatalf("wrong stage or continued after failure: stdout=%q stderr=%q", out, stderr)
	}
}

func TestCommandPrivateDNSLifecycle(t *testing.T) {
	t.Parallel()
	bootstrap, domain, trust := listenUDP(t), listenUDP(t), listenUDP(t)
	joinedLDAP := srvName("_ldap", "home.test")
	joinedKRB := srvName("_kerberos", "home.test")
	trustedLDAP := srvName("_ldap", "other.test")
	for _, spec := range []struct {
		socket *net.UDPConn
		names  []string
	}{
		{socket: bootstrap, names: []string{joinedLDAP, trustedLDAP}},
		{socket: domain, names: []string{joinedLDAP, joinedKRB}},
		{socket: trust, names: []string{trustedLDAP}},
	} {
		done := make(chan error, 1)
		go func() { done <- answerQueries(spec.socket, spec.names) }()
		t.Cleanup(func() {
			if err := <-done; err != nil {
				t.Error(err)
			}
		})
	}
	cmd := newDiagnosticCommand(nil, func() []string { t.Error("override must bypass OS loading"); return nil })
	cmd.SetArgs([]string{
		"live-test", "-c", testConfig(t), "--bootstrap-dns", bootstrap.LocalAddr().String(),
		"--all-dc", domain.LocalAddr().String(), "--pref-dc", "192.0.2.10",
		"--trust-dom", "other.test", "--trust-dom-all-dc", trust.LocalAddr().String(),
		"--dc-delay-ms=0", "--pref-dc-delay-ms=0", "--trust-dom-delay-ms=0",
	})
	var out, stderr bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&stderr)
	if code := diagnosticExitCode(t.Context(), cmd); code != 0 || stderr.Len() != 0 {
		t.Fatalf("got exit %d, stdout %q, stderr %q", code, &out, &stderr)
	}
	if strings.Count(out.String(), "   SRV ") != 5 || !strings.HasSuffix(out.String(), successReport) {
		t.Fatalf("incomplete diagnostic output: %s", &out)
	}
}

func listenUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := socket.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := socket.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return socket
}

func answerQueries(socket *net.UDPConn, names []string) error {
	for _, name := range names {
		if err := answerQuery(socket, name, false); err != nil {
			return err
		}
	}
	if err := socket.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		return err
	}
	var b [1]byte
	if _, _, err := socket.ReadFromUDP(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		return errors.New("unexpected additional DNS datagram or socket failure")
	}
	return nil
}

func answerQuery(socket *net.UDPConn, name string, truncate bool) error {
	return replySRV(socket, name, func(msg *dnsmessage.Message) {
		msg.Truncated = truncate
		if !truncate {
			setSRVAnswer(msg, "dc.home.test.")
		}
	})
}

func replySRV(socket *net.UDPConn, name string, reply func(*dnsmessage.Message)) error {
	var b [4096]byte
	n, peer, err := socket.ReadFromUDP(b[:])
	if err != nil {
		return err
	}
	var msg dnsmessage.Message
	if decodeErr := msg.Unpack(b[:n]); decodeErr != nil {
		return decodeErr
	}
	want := dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeSRV, Class: dnsmessage.ClassINET}
	if msg.Response || len(msg.Questions) != 1 || msg.Questions[0] != want {
		return fmt.Errorf("expected SRV query for %s, got %v (response=%t)", name, msg.Questions, msg.Response)
	}
	msg.Response = true
	msg.Additionals = nil
	reply(&msg)
	packet, err := msg.Pack()
	if err != nil {
		return err
	}
	n, err = socket.WriteToUDP(packet, peer)
	if err == nil && n != len(packet) {
		return io.ErrShortWrite
	}
	return err
}

func setSRVAnswer(msg *dnsmessage.Message, target string) {
	msg.Answers = []dnsmessage.Resource{{
		Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 300},
		Body:   &dnsmessage.SRVResource{Target: dnsmessage.MustNewName(target), Port: 389},
	}}
}

func checkNoDNSDatagrams(t *testing.T, peer *net.UDPConn) {
	t.Helper()
	if err := peer.SetReadDeadline(time.Now().Add(25 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, _, err := peer.ReadFromUDP(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("unexpected DNS traffic at %s or socket failure: %v", peer.LocalAddr(), err)
	}
}
