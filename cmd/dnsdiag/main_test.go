package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func testConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("domain:\n  dns_domain: home.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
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
			cmd := newDiagnosticCommand(func() []string { loads++; return []string{"0.0.0.0", "not-an-address"} })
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
	cmd := newDiagnosticCommand(func() []string { t.Error("override must bypass OS loading"); return nil })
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
	var b [4096]byte
	n, peer, err := socket.ReadFromUDP(b[:])
	if err != nil {
		return err
	}
	var msg dnsmessage.Message
	if decodeErr := msg.Unpack(b[:n]); decodeErr != nil {
		return decodeErr
	}
	if len(msg.Questions) != 1 || msg.Questions[0].Name.String() != name || msg.Questions[0].Type != dnsmessage.TypeSRV {
		return errors.New("unexpected DNS question")
	}
	msg.Response, msg.Truncated = true, truncate
	msg.Additionals = nil
	if !truncate {
		msg.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Class: dnsmessage.ClassINET, TTL: 300},
			Body:   &dnsmessage.SRVResource{Target: dnsmessage.MustNewName("dc.home.test."), Port: 389},
		}}
	}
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
