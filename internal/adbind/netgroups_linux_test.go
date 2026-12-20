//go:build linux

package adbind

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxNetgroupOptInWiresPolicyCapabilitiesAndResponder(t *testing.T) {
	cfg, path := runtimeFixture(t, false, false)
	socket := filepath.Join(filepath.Dir(path), "nss")
	cfg.IdentityQueries = &config.IdentityQueriesConfig{
		Netgroups: config.QueryNetgroupsConfig{Enabled: true, Schema: "rfc2307", BaseDN: "OU=Netgroups,DC=example,DC=test"},
		Endpoints: []config.QueryEndpointConfig{{Name: "nss", Enabled: true, Kind: "sssd-nss", Profile: "debian12-amd64", Path: socket}},
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Netgroups: func(context.Context, string) ([]netgroup.Triple, error) {
			return []netgroup.Triple{{Host: "host"}}, nil
		},
		Open: func(context.Context) (identityquery.Backend, func() error) {
			t.Error("netgroup runtime incorrectly opened identity cache")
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
	waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "netgroup endpoint readiness")
	status := engine.Snapshot()
	if len(status.IdentityQueries) != 1 || !status.IdentityQueries[0].Netgroups || status.IdentityQueries[0].Enumeration ||
		!slices.Contains(status.IdentityQueries[0].Capabilities, "SETNETGRENT") ||
		slices.Contains(status.IdentityQueries[0].Capabilities, "GETNETGRENT") || !status.Policy.Netgroups.Enabled {
		t.Fatal("runtime status or capabilities dropped the effective provider policy", status)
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
	if connSetDeadlineErr := conn.SetDeadline(time.Now().Add(time.Second)); connSetDeadlineErr != nil {
		t.Fatal(connSetDeadlineErr)
	}
	packet, err := protocol.MarshalSSSDResponse(0x61, 0, []byte("root\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(packet); err != nil {
		t.Fatal(err)
	}
	header := make([]byte, protocol.SSSDHeaderSize)
	if _, err := io.ReadFull(conn, header); err != nil {
		t.Fatal(err)
	}
	body := make([]byte, int(binary.LittleEndian.Uint32(header))-protocol.SSSDHeaderSize)
	if _, err := io.ReadFull(conn, body); err != nil {
		t.Fatal(err)
	}
	if binary.LittleEndian.Uint32(header[8:]) != 0 || len(body) != 19 ||
		binary.LittleEndian.Uint32(body) != 2 || string(body[12:]) != "host\x00\x00\x00" {
		t.Fatal("runtime did not publish a complete netgroup snapshot", header, body)
	}
}
