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

	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxAutofsSeparateSocketWithoutHostMutation(t *testing.T) {
	cfg, path := runtimeFixture(t, false, false)
	socket := filepath.Join(filepath.Dir(path), "autofs")
	cfg.IdentityQueries = &config.IdentityQueriesConfig{
		Automount: config.QueryAutomountConfig{Enabled: true, Schema: "nis", BaseDN: "OU=Maps,DC=example,DC=test", MasterMap: "auto.master"},
		Endpoints: []config.QueryEndpointConfig{{Name: "autofs", Enabled: true, Kind: "sssd-autofs", Profile: "debian12-amd64", Path: socket}},
	}
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test",
		Automount: func(context.Context) ([]automountmap.Map, error) {
			return []automountmap.Map{{Name: "auto.home", Entries: []automountmap.Entry{{Key: "alice", Information: "server:/home/alice"}}}}, nil
		},
		DatabaseCheckpoint: func(context.Context) (func(context.Context) error, error) {
			return func(context.Context) error { return nil }, nil
		},
		Open: func(context.Context) (identityquery.Backend, func() error) {
			t.Error("autofs opened POSIX backend")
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
	waitLinux(t, func() bool { return engine.Snapshot().Readiness == "ready" }, "autofs endpoint readiness")
	status := engine.Snapshot()
	if engine.automount != nil || status.Automount != nil || status.Policy.AutomountSync != nil || status.Policy.QueryAutomount == nil ||
		!status.Policy.QueryAutomount.Enabled || len(status.IdentityQueries) != 1 {
		t.Fatal("query enabled host mutation or lost source policy", status)
	}
	endpoint := status.IdentityQueries[0]
	if !endpoint.Automount || endpoint.Kind != "sssd-autofs" || endpoint.Enumeration || endpoint.Netgroups || endpoint.Services ||
		len(endpoint.Capabilities) != 5 || !slices.Contains(endpoint.Capabilities, "GETAUTOMNTBYNAME") {
		t.Fatal("endpoint capabilities coupled NSS", endpoint)
	}
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(); err != nil {
			t.Errorf("close connection: %v", err)
		}
	}()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, query := range []struct {
		command uint32
		body    []byte
	}{
		{0xd1, []byte("auto.home\x00")},
		{0xd2, append(append([]byte{9, 0, 0, 0}, []byte("auto.home\x00")...), []byte{0, 0, 0, 0, 1, 0, 0, 0}...)},
		{0xd4, nil},
	} {
		packet, err := protocol.MarshalSSSDResponse(query.command, 0, query.body)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(packet); err != nil {
			t.Fatal(err)
		}
		var header [16]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			t.Fatal(err)
		}
		body := make([]byte, int(binary.LittleEndian.Uint32(header[:]))-16)
		if _, err := io.ReadFull(conn, body); err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(header[8:]) != 0 || query.command != 0xd4 && (len(body) < 4 || binary.LittleEndian.Uint32(body) != 1) {
			t.Fatal("actual autofs socket failed", query.command, header, body)
		}
	}
}
