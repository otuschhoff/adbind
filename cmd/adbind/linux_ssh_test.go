//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/sshkeys"
)

func TestLinuxSSHKernelPeerDefaultDenyAndExplicitAdmission(t *testing.T) {
	for _, allowed := range []bool{false, true} {
		t.Run(map[bool]string{false: "default-deny", true: "explicit-admission"}[allowed], func(t *testing.T) {
			cfg, path := runtimeFixture(t, false, false)
			socket := filepath.Join(filepath.Dir(path), "ssh")
			cfg.IdentityQueries = &config.IdentityQueriesConfig{
				SSH:       config.QuerySSHConfig{Users: config.QueryDatabaseConfig{Enabled: true, Schema: "openssh-lpk-ad", BaseDN: "OU=SSH,DC=example,DC=test"}},
				Endpoints: []config.QueryEndpointConfig{{Name: "ssh", Kind: "sssd-ssh", Enabled: true, Profile: "debian12-amd64", Path: socket}},
			}
			if allowed {
				cfg.IdentityQueries.Access.SSH.AllowedUIDs = []uint32{uint32(os.Geteuid())}
			}
			public, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, 32)).Public())
			if err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int32
			service, err := identityquery.New([]identityquery.Scope{{
				DNSName: "example.test",
				SSHUsers: func(context.Context) ([]sshkeys.Record, error) {
					calls.Add(1)
					return []sshkeys.Record{{Name: "alice", Keys: [][]byte{public.Marshal()}}}, nil
				},
				DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
					return func(context.Context) error { return nil }, nil
				},
				Open: func(context.Context) (identityquery.Backend, func() error) {
					t.Error("SSH opened POSIX backend")
					return nil, nil
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Retire()
			source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
			engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
				return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
					result, fixtureGenerationErr := fixtureGeneration(engine, candidate, true)
					result.Queries = service
					return result, fixtureGenerationErr
				}
			})
			waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "SSH endpoint readiness")
			status := engine.Snapshot()
			if engine.automount != nil || status.Policy.QuerySSH == nil || status.Policy.AutomountSync != nil || len(status.IdentityQueries) != 1 {
				t.Fatal("SSH coupled host mutation", status)
			}
			endpoint := status.IdentityQueries[0]
			if !endpoint.SSHUsers || endpoint.SSHHosts || endpoint.Enumeration || endpoint.Automount || endpoint.Netgroups ||
				!slices.Equal(endpoint.Capabilities, []string{"GET_VERSION", "SSH_GET_USER_PUBKEYS"}) {
				t.Fatal("SSH capabilities inaccurate", endpoint)
			}
			conn, err := net.DialTimeout("unix", socket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if closeErr := conn.Close(); closeErr != nil {
					t.Errorf("close connection: %v", closeErr)
				}
			}()
			if connSetDeadlineErr := conn.SetDeadline(time.Now().Add(3 * time.Second)); connSetDeadlineErr != nil {
				t.Fatal(connSetDeadlineErr)
			}
			body := append([]byte{2, 0, 0, 0, 6, 0, 0, 0}, []byte("alice\x00")...)
			body = append(body, 0, 0, 0, 0)
			frame, err := protocol.MarshalSSSDResponse(0xe1, 0, body)
			if err != nil {
				t.Fatal(err)
			}
			_, writeErr := conn.Write(frame)
			var header [16]byte
			_, readErr := io.ReadFull(conn, header[:])
			if !allowed {
				if readErr == nil {
					t.Fatal("unlisted kernel UID admitted")
				}
				waitLinux(t, func() bool { return engine.Snapshot().IdentityQueries[0].AccessDenials == 1 }, "kernel peer denial")
				if calls.Load() != 0 {
					t.Fatal("denied peer performed provider work")
				}
				return
			}
			if writeErr != nil || readErr != nil {
				t.Fatal(writeErr, readErr)
			}
			reply := make([]byte, int(binary.LittleEndian.Uint32(header[:]))-16)
			if _, err := io.ReadFull(conn, reply); err != nil {
				t.Fatal(err)
			}
			if binary.LittleEndian.Uint32(header[8:]) != 0 || binary.LittleEndian.Uint32(reply) != 1 || calls.Load() != 1 ||
				!bytes.HasSuffix(reply, public.Marshal()) {
				t.Fatal("real SSH socket query failed", header, reply, calls.Load())
			}
		})
	}
}
