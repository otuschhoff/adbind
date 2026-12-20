//go:build linux

package adbind

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/internal/testcert"
	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/subidranges"
)

func TestLinuxSubIDAndCertificatePublicNSSOptInStatusAndSharedAdmission(t *testing.T) {
	der := testcert.DER(t, 0)
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			cfg, path := runtimeFixture(t, false, false)
			cfg.ServiceLimits.IOTimeout = 3 * time.Second
			cfg.ServiceLimits.MaxBytes = netutil.FramedQueryConnectionBytes + netutil.FramedQuerySubIDWorkingBytes + netutil.FramedQueryCertificateWorkingBytes
			socket := filepath.Join(filepath.Dir(path), "nss")
			secondSocket := filepath.Join(filepath.Dir(path), "nss2")
			cfg.IdentityQueries = &config.IdentityQueriesConfig{
				SubIDs:       config.QueryDatabaseConfig{Enabled: enabled, Schema: "ipa-subid-ad", BaseDN: "OU=SubIDs,DC=example,DC=test"},
				Certificates: config.QueryDatabaseConfig{Enabled: enabled, Schema: "ad-usercertificate-exact", BaseDN: "OU=CertificateUsers,DC=example,DC=test"},
				Endpoints: []config.QueryEndpointConfig{
					{Name: "nss", Kind: "sssd-nss", Enabled: true, Profile: "debian12-amd64", Path: socket},
					{Name: "nss2", Kind: "sssd-nss", Enabled: true, Profile: "debian12-amd64", Path: secondSocket},
				},
			}
			base, backend := querytest.New(t)
			defer base.Retire()
			var calls, certificateCalls atomic.Int32
			service, err := identityquery.New([]identityquery.Scope{{
				DNSName: "example.test",
				SubIDs: func(context.Context) ([]subidranges.Record, error) {
					calls.Add(1)
					return []subidranges.Record{{
						OwnerDN: "CN=alice,DC=example,DC=test",
						UID:     subidranges.Range{Start: 2147483648, Count: 65536}, GID: subidranges.Range{Start: 3000000000, Count: 32768},
					}}, nil
				},
				Certificates: func(context.Context) ([]certmapping.Record, error) {
					certificateCalls.Add(1)
					return []certmapping.Record{{Name: "alice", OwnerDN: "CN=alice,DC=example,DC=test", Certificates: [][]byte{der}}}, nil
				},
				DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
					return func(context.Context) error { return nil }, nil
				},
				Open: func(ctx context.Context) (identityquery.Backend, func() error) {
					bound := *backend
					bound.Context = ctx
					return &bound, func() error { return nil }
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
			waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "subID NSS readiness")
			status := engine.Snapshot()
			if engine.automount != nil || len(status.IdentityQueries) != 2 || (status.Policy.QuerySubIDs != nil) != enabled || (status.Policy.QueryCertificates != nil) != enabled {
				t.Fatal("public NSS sources coupled unrelated mutation or inaccurate policy", status)
			}
			for _, endpoint := range status.IdentityQueries {
				if endpoint.SubIDs != enabled || slices.Contains(endpoint.Capabilities, "GET_SUBID_RANGES") != enabled ||
					endpoint.Certificates != enabled || slices.Contains(endpoint.Capabilities, "GETNAMEBYCERT") != enabled || slices.Contains(endpoint.Capabilities, "GETLISTBYCERT") != enabled ||
					endpoint.Sudo || endpoint.Enumeration || endpoint.Automount || endpoint.Netgroups {
					t.Fatal("inaccurate subID capabilities", endpoint)
				}
			}
			conn := dialSubIDNSS(t, socket)
			defer func() {
				if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
					t.Errorf("close connection: %v", closeErr)
				}
			}()
			frame, err := protocol.MarshalSSSDResponse(0x130, 0, []byte("alice\x00"))
			if err != nil {
				t.Fatal(err)
			}
			if _, connWriteErr := conn.Write(frame); connWriteErr != nil {
				t.Fatal(connWriteErr)
			}
			var header [16]byte
			if _, readFullErr := io.ReadFull(conn, header[:]); readFullErr != nil {
				t.Fatal(readFullErr)
			}
			if !enabled {
				if binary.LittleEndian.Uint32(header[8:]) != 95 || binary.LittleEndian.Uint32(header[:]) != 16 || calls.Load() != 0 || backend.Calls.Load() != 0 {
					t.Fatal("disabled subID performed work or became absence", header, calls.Load())
				}
				conn = reconnectSubIDNSS(t, conn, socket)
			} else {
				var body [24]byte
				if _, readFullErr := io.ReadFull(conn, body[:]); readFullErr != nil || binary.LittleEndian.Uint32(header[8:]) != 0 ||
					binary.LittleEndian.Uint32(body[8:]) != 2147483648 || binary.LittleEndian.Uint32(body[16:]) != 3000000000 || calls.Load() != 1 {
					t.Fatal("public NSS subordinate IDs failed", header, body, readFullErr, calls.Load())
				}
			}

			frame, err = protocol.MarshalSSSDResponse(0x116, 0, append([]byte(base64.StdEncoding.EncodeToString(der)), 0))
			if err != nil {
				t.Fatal(err)
			}
			if _, connWriteErr := conn.Write(frame); connWriteErr != nil {
				t.Fatal(connWriteErr)
			}
			if _, readFullErr := io.ReadFull(conn, header[:]); readFullErr != nil {
				t.Fatal(readFullErr)
			}
			if !enabled {
				if binary.LittleEndian.Uint32(header[8:]) != 95 || binary.LittleEndian.Uint32(header[:]) != 16 ||
					certificateCalls.Load() != 0 || calls.Load() != 0 || backend.Calls.Load() != 0 {
					t.Fatal("disabled certificate performed work or became absence", header, certificateCalls.Load())
				}
				return
			}
			var certificateBody [31]byte
			if _, readFullErr := io.ReadFull(conn, certificateBody[:]); readFullErr != nil || binary.LittleEndian.Uint32(header[8:]) != 0 || binary.LittleEndian.Uint32(header[:]) != 47 ||
				binary.LittleEndian.Uint32(certificateBody[:]) != 1 || binary.LittleEndian.Uint32(certificateBody[4:]) != 0 || binary.LittleEndian.Uint32(certificateBody[8:]) != 1 ||
				!bytes.Equal(certificateBody[12:], []byte("alice@example.test\x00")) || certificateCalls.Load() != 1 {
				t.Fatal("public NSS certificate mapping failed", header, certificateBody, readFullErr, certificateCalls.Load())
			}
			waitLinux(t, func() bool {
				return engine.observation().Admission.ReservedBytes == cfg.ServiceLimits.MaxBytes
			}, "full additive NSS source working-set reservation")
			second, err := net.DialTimeout("unix", secondSocket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := second.Close(); err != nil {
					t.Errorf("close second connection: %v", err)
				}
			}()
			if err := second.SetDeadline(time.Now().Add(time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := second.Write(frame); err == nil {
				if _, err := io.ReadFull(second, header[:]); err == nil {
					t.Fatal("second endpoint bypassed shared byte budget")
				}
			}
			waitLinux(t, func() bool { return engine.observation().Admission.RejectedWork > 0 }, "cross-endpoint subID budget refusal")
			if calls.Load() != 1 || certificateCalls.Load() != 1 {
				t.Fatal("rejected peer performed provider work", calls.Load(), certificateCalls.Load())
			}
		})
	}
}

func dialSubIDNSS(t *testing.T, socket string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatalf("dial NSS fixture: %v", err)
	}
	if deadlineErr := conn.SetDeadline(time.Now().Add(3 * time.Second)); deadlineErr != nil {
		if closeErr := conn.Close(); closeErr != nil {
			t.Errorf("close NSS fixture after deadline setup failed: %v", closeErr)
		}
		t.Fatalf("set NSS fixture deadline: %v", deadlineErr)
	}
	return conn
}

func reconnectSubIDNSS(t *testing.T, conn net.Conn, socket string) net.Conn {
	t.Helper()
	if err := conn.Close(); err != nil {
		t.Fatalf("close NSS fixture before reconnecting: %v", err)
	}
	return dialSubIDNSS(t, socket)
}
