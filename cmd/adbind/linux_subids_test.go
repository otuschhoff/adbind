//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/subidranges"
)

func TestLinuxSubIDPublicNSSOptInStatusAndSharedAdmission(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			cfg, path := runtimeFixture(t, false, false)
			cfg.ServiceLimits.IOTimeout = 3 * time.Second
			cfg.ServiceLimits.MaxBytes = netutil.FramedQueryConnectionBytes + netutil.FramedQuerySubIDWorkingBytes
			socket := filepath.Join(filepath.Dir(path), "nss")
			secondSocket := filepath.Join(filepath.Dir(path), "nss2")
			cfg.IdentityQueries = &config.IdentityQueriesConfig{
				SubIDs: config.QueryDatabaseConfig{Enabled: enabled, Schema: "ipa-subid-ad", BaseDN: "OU=SubIDs,DC=example,DC=test"},
				Endpoints: []config.QueryEndpointConfig{
					{Name: "nss", Kind: "sssd-nss", Enabled: true, Profile: "debian12-amd64", Path: socket},
					{Name: "nss2", Kind: "sssd-nss", Enabled: true, Profile: "debian12-amd64", Path: secondSocket},
				},
			}
			base, backend := querytest.New(t)
			defer base.Retire()
			var calls atomic.Int32
			service, err := identityquery.New([]identityquery.Scope{{
				DNSName: "example.test",
				SubIDs: func(context.Context) ([]subidranges.Record, error) {
					calls.Add(1)
					return []subidranges.Record{{OwnerDN: "CN=alice,DC=example,DC=test",
						UID: subidranges.Range{Start: 2147483648, Count: 65536}, GID: subidranges.Range{Start: 3000000000, Count: 32768}}}, nil
				},
				DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
					return func(context.Context) error { return nil }, nil
				},
				Open: func(ctx context.Context) (identityquery.Backend, func() error) {
					copy := *backend
					copy.Context = ctx
					return &copy, func() error { return nil }
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Retire()
			source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
			engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
				return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
					result, err := fixtureGeneration(engine, candidate, true)
					result.Queries = service
					return result, err
				}
			})
			waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "subID NSS readiness")
			status := engine.Snapshot()
			if engine.automount != nil || len(status.IdentityQueries) != 2 || (status.Policy.QuerySubIDs != nil) != enabled {
				t.Fatal("subIDs coupled unrelated mutation", status)
			}
			for _, endpoint := range status.IdentityQueries {
				if endpoint.SubIDs != enabled || slices.Contains(endpoint.Capabilities, "GET_SUBID_RANGES") != enabled ||
					endpoint.Sudo || endpoint.Enumeration || endpoint.Automount || endpoint.Netgroups {
					t.Fatal("inaccurate subID capabilities", endpoint)
				}
			}
			conn, err := net.DialTimeout("unix", socket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			frame, err := protocol.MarshalSSSDResponse(0x130, 0, []byte("alice\x00"))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := conn.Write(frame); err != nil {
				t.Fatal(err)
			}
			var header [16]byte
			if _, err := io.ReadFull(conn, header[:]); err != nil {
				t.Fatal(err)
			}
			if !enabled {
				if binary.LittleEndian.Uint32(header[8:]) != 95 || binary.LittleEndian.Uint32(header[:]) != 16 || calls.Load() != 0 || backend.Calls.Load() != 0 {
					t.Fatal("disabled subID performed work or became absence", header, calls.Load())
				}
				return
			}
			var body [24]byte
			if _, err := io.ReadFull(conn, body[:]); err != nil || binary.LittleEndian.Uint32(header[8:]) != 0 ||
				binary.LittleEndian.Uint32(body[8:]) != 2147483648 || binary.LittleEndian.Uint32(body[16:]) != 3000000000 || calls.Load() != 1 {
				t.Fatal("public NSS subordinate IDs failed", header, body, err, calls.Load())
			}
			waitLinux(t, func() bool {
				return engine.observation().Admission.ReservedBytes == cfg.ServiceLimits.MaxBytes
			}, "full subID working-set reservation")
			second, err := net.DialTimeout("unix", secondSocket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer second.Close()
			if err := second.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := second.Write(frame); err == nil {
				if _, err := io.ReadFull(second, header[:]); err == nil {
					t.Fatal("second endpoint bypassed shared byte budget")
				}
			}
			waitLinux(t, func() bool { return engine.observation().Admission.RejectedWork > 0 }, "cross-endpoint subID budget refusal")
			if calls.Load() != 1 {
				t.Fatal("rejected peer performed provider work", calls.Load())
			}
		})
	}
}
