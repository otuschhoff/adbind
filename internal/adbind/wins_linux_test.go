//go:build linux

package adbind

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

func TestLinuxWINSUnicastSourceWithoutADAndSharedAdmission(t *testing.T) {
	upstream, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		var packet [512]byte
		for {
			count, peer, builderFinishErr := upstream.ReadFrom(packet[:])
			if builderFinishErr != nil {
				if !errors.Is(builderFinishErr, net.ErrClosed) {
					t.Error(builderFinishErr)
				}
				return
			}
			calls.Add(1)
			var parser dnsmessage.Parser
			header, builderFinishErr := parser.Start(packet[:count])
			if builderFinishErr != nil {
				t.Error(builderFinishErr)
				return
			}
			query, builderFinishErr := parser.Question()
			if builderFinishErr != nil || query.Type != 0x20 || header.Response || !header.RecursionDesired {
				t.Error("runtime WINS request not NB<20> unicast recursive query", query, header, builderFinishErr)
				return
			}
			builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true})
			if builderStartAnswersErr := builder.StartAnswers(); builderStartAnswersErr != nil {
				t.Error(builderStartAnswersErr)
				return
			}
			if builderUnknownResourceErr := builder.UnknownResource(dnsmessage.ResourceHeader{Name: query.Name, Type: query.Type, Class: dnsmessage.ClassINET},
				dnsmessage.UnknownResource{Type: query.Type, Data: []byte{0, 0, 192, 0, 2, 7}}); builderUnknownResourceErr != nil {
				t.Error(builderUnknownResourceErr)
				return
			}
			reply, builderFinishErr := builder.Finish()
			if builderFinishErr != nil {
				t.Error(builderFinishErr)
				return
			}
			if _, upstreamWriteToErr := upstream.WriteTo(reply, peer); upstreamWriteToErr != nil {
				t.Error(upstreamWriteToErr)
				return
			}
		}
	}()
	t.Cleanup(func() {
		if closeErr := upstream.Close(); closeErr != nil {
			t.Errorf("close upstream: %v", closeErr)
		}
		<-done
	})
	cfg, path := runtimeFixture(t, false, false)
	cfg.ServiceLimits.MaxBytes = netutil.FramedQueryConnectionBytes
	cfg.ServiceLimits.IOTimeout = 3 * time.Second
	socket := filepath.Join(filepath.Dir(path), "wins")
	secondSocket := filepath.Join(filepath.Dir(path), "wins2")
	cfg.IdentityQueries = &config.IdentityQueriesConfig{
		WINS: config.QueryWINSConfig{Enabled: true, Server: upstream.LocalAddr().String(), AllowedReverseNetworks: []string{"192.0.2.7/32"}},
		Endpoints: []config.QueryEndpointConfig{
			{Name: "wins", Enabled: true, Kind: "winbind", Profile: "debian12-amd64", Path: socket},
			{Name: "wins2", Enabled: true, Kind: "winbind", Profile: "debian12-amd64", Path: secondSocket},
		},
	}
	source := &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
	engine := fixtureEngine(t, cfg, source.read, func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
			return fixtureGeneration(engine, candidate, false)
		}
	})
	status := engine.Snapshot()
	if status.DirectoryReady || status.Policy.QueryWINS == nil || status.WinbindEnabled || engine.automount != nil || len(status.IdentityQueries) != 2 {
		t.Fatal("WINS required AD readiness or enabled unrelated mutation", status)
	}
	for _, endpoint := range status.IdentityQueries {
		if !endpoint.WINS || !endpoint.Bound || !slices.Contains(endpoint.Capabilities, "WINS_BYNAME") || !slices.Contains(endpoint.Capabilities, "WINS_BYIP") ||
			endpoint.Enumeration || endpoint.Certificates || endpoint.SubIDs {
			t.Fatal("untruthful WINS status", endpoint)
		}
	}
	profile, err := protocol.NativeWinbindProfileByID("debian12-amd64")
	if err != nil {
		t.Fatal(err)
	}
	commands, err := protocol.NativeCommands(profile.InterfaceVersion())
	if err != nil {
		t.Fatal(err)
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
	exchange := func(command, text string) []byte {
		t.Helper()
		var number uint32
		found := false
		for _, entry := range commands {
			if entry.Name == command {
				number, found = entry.Wire, true
			}
		}
		if !found {
			t.Fatal("missing frozen native command", command)
		}
		request := make([]byte, profile.RequestSize())
		binary.LittleEndian.PutUint32(request, fixtureNativeRequestSize(t, len(request)))
		binary.LittleEndian.PutUint32(request[4:], number)
		copy(request[profile.DataOffset():], text)
		if _, connWriteErr := conn.Write(request); connWriteErr != nil {
			t.Fatal(connWriteErr)
		}
		reply := make([]byte, protocol.NativeWinbindResponseSize)
		if _, readFullErr := io.ReadFull(conn, reply); readFullErr != nil {
			t.Fatal(readFullErr)
		}
		return reply
	}
	if reply := exchange("INTERFACE_VERSION", ""); binary.LittleEndian.Uint32(reply[4:]) != 2 {
		t.Fatal("native bootstrap failed")
	}
	reply := exchange("WINS_BYNAME", "Server")
	value, err := protocol.NativeWinbindString(reply[8:264])
	if err != nil || binary.LittleEndian.Uint32(reply[4:]) != 2 || value != "192.0.2.7\tServer\n" || calls.Load() != 1 {
		t.Fatal("actual runtime did not use configured unicast source", value, reply[4:8], err, calls.Load())
	}
	if reply := exchange("WINS_BYIP", "192.0.2.8"); binary.LittleEndian.Uint32(reply[4:]) != 0 || calls.Load() != 1 {
		t.Fatal("unpermitted reverse target caused traffic/success", calls.Load())
	}
	if reply := exchange("DOMAIN_NAME", ""); binary.LittleEndian.Uint32(reply[4:]) != 0 || engine.Snapshot().DirectoryReady {
		t.Fatal("WINS success manufactured identity readiness")
	}
	waitLinux(t, func() bool { return engine.observation().Admission.ReservedBytes == cfg.ServiceLimits.MaxBytes }, "WINS native reservation")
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
	var probe [4]byte
	if _, err := io.ReadFull(second, probe[:]); !errors.Is(err, io.EOF) {
		t.Fatal("shared admission did not close refused WINS connection", err)
	}
	waitLinux(t, func() bool { return engine.observation().Admission.RejectedWork > 0 }, "WINS shared endpoint exclusion")
	if calls.Load() != 1 {
		t.Fatal("rejected connection reached network provider")
	}
}
