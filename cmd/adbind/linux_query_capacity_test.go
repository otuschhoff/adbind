//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/stats"
)

var capacityKinds = []string{"winbind", "sssd-nss", "nslcd", "userdb"}

const capacityWorkingBytes = 3*netutil.FramedQueryEnumerationConnectionBytes + netutil.UserDBConnectionBytes

type capacityGate struct {
	entered atomic.Int64
	release chan struct{}
}

type capacityRuntime struct {
	engine      *linuxEngine
	source      *linuxFixtureSource
	paths       map[string]string
	calls       atomic.Int64
	generation  atomic.Uint64
	gate        atomic.Pointer[capacityGate]
	unavailable atomic.Bool
}

func newCapacityRuntime(t testing.TB, kinds []string, records int, limits netutil.Limits) *capacityRuntime {
	t.Helper()
	return newCapacityRuntimeWithPayload(t, kinds, records, 0, limits)
}

func newCapacityRuntimeWithPayload(t testing.TB, kinds []string, records, padding int, limits netutil.Limits) *capacityRuntime {
	t.Helper()
	cfg, _ := runtimeFixture(t, false, false)
	cfg.ServiceLimits = limits.WithDefaults()
	root, err := os.MkdirTemp("", "adbind-lq08-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
	})
	f := &capacityRuntime{paths: make(map[string]string)}
	cfg.IdentityQueries = &config.IdentityQueriesConfig{}
	cfg.IdentityQueries.Enumeration.Enabled = true
	for _, kind := range kinds {
		name, profile := kind, "debian12-amd64"
		if kind == "userdb" {
			name = protocol.UserDBService
			profile = "fedora44-amd64"
		}
		f.paths[kind] = filepath.Join(root, name)
		cfg.IdentityQueries.Endpoints = append(cfg.IdentityQueries.Endpoints, config.QueryEndpointConfig{
			Name: kind, Enabled: true, Kind: kind, Path: f.paths[kind], Profile: profile,
		})
	}
	f.source = &linuxFixtureSource{cfg: cfg.Snapshot(), version: 1}
	f.engine = fixtureEngine(t, cfg, f.source.read, func(engine *linuxEngine) reconfigure.Prepare {
		return func(_ context.Context, candidate *config.Config) (reconfigure.Candidate, error) {
			result, err := fixtureGeneration(engine, candidate, true)
			if err != nil {
				return result, err
			}
			service, backend := querytest.New(t)
			generation := f.generation.Add(1)
			backend.Calls = &f.calls
			backend.Users = nil
			backend.Groups[1].Members = nil
			for index := range records {
				name := fmt.Sprintf("user%04d", index)
				if index == 0 {
					name = "alice"
				}
				backend.Users = append(backend.Users, &ldapattr.UserInfo{
					Username: name, UID: uint32(20001 + index), GID: 21001,
					SID: fmt.Sprintf("%s-%d", querytest.SID, 10000+index),
					DN:  "CN=" + name + ",DC=example,DC=test", Gecos: fmt.Sprintf("generation-%d", generation),
					HomeDirectory: "/home/" + name, Shell: "/bin/sh",
				})
				if index != 0 && padding != 0 {
					backend.Users[index].Gecos += strings.Repeat("g", padding)
				}
				backend.Groups[1].Members = append(backend.Groups[1].Members, name)
			}
			backend.Before = func(ctx context.Context) error {
				if f.unavailable.Load() {
					return errors.New("synthetic capacity source unavailable")
				}
				if gate := f.gate.Load(); gate != nil {
					gate.entered.Add(1)
					select {
					case <-gate.release:
					case <-ctx.Done():
						return ctx.Err()
					}
				}
				return ctx.Err()
			}
			result.Queries = service
			return result, nil
		}
	})
	waitLinux(t, func() bool { return f.engine.Snapshot().Readiness == "ready" }, "capacity generation")
	return f
}

func (f *capacityRuntime) refresh(ctx context.Context) error {
	f.source.change(func(*config.Config) {})
	return f.engine.manager.Reload(ctx, f.source.read, true)
}

type capacityClient struct {
	kind   string
	path   string
	conn   net.Conn
	reader *bufio.Reader
}

func (f *capacityRuntime) client(kind string) *capacityClient {
	return &capacityClient{kind: kind, path: f.paths[kind]}
}

func (c *capacityClient) close() error {
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn, c.reader = nil, nil
	return err
}

func closeCapacityClient(t testing.TB, client *capacityClient) {
	t.Helper()
	if err := client.close(); err != nil {
		t.Error(err)
	}
}

func (c *capacityClient) connect() error {
	if c.conn != nil {
		return nil
	}
	conn, err := net.DialTimeout("unix", c.path, time.Second)
	if err != nil {
		return err
	}
	c.conn, c.reader = conn, bufio.NewReader(conn)
	if c.kind != "winbind" {
		return nil
	}
	if sendErr := c.send("version", 0); sendErr != nil {
		return sendErr
	}
	reply, err := c.receive()
	if err != nil || len(reply) < 12 || !c.success(reply) || binary.LittleEndian.Uint32(reply[8:]) != 32 {
		return errors.Join(err, errors.New("native capacity interface negotiation failed"))
	}
	return nil
}

func capacityWord(order binary.ByteOrder, value uint32) []byte {
	body := make([]byte, 4)
	order.PutUint32(body, value)
	return body
}

func reportCapacityPercentiles(b *testing.B, buckets [64]uint64) {
	b.Helper()
	iterations := b.N
	if iterations < 0 {
		b.Fatalf("negative benchmark iteration count: %d", iterations)
		return
	}
	for _, percent := range []uint64{50, 95, 99} {
		threshold := (uint64(iterations)*percent + 99) / 100
		var seen uint64
		for bucket, count := range buckets {
			seen += count
			if seen >= threshold {
				b.ReportMetric(float64(uint64(1)<<bucket), fmt.Sprintf("p%d-upper-ns", percent))
				break
			}
		}
	}
}

func (c *capacityClient) packet(operation string, value uint32) ([]byte, error) {
	switch c.kind {
	case "winbind":
		profile, err := protocol.NativeWinbindProfileByID("debian12-amd64")
		if err != nil {
			return nil, err
		}
		names := map[string]string{"version": "INTERFACE_VERSION", "point": "GETPWUID", "group": "GETGRGID", "start": "SETPWENT", "page": "GETPWENT", "end": "ENDPWENT"}
		commands, err := protocol.NativeCommands(profile.InterfaceVersion())
		if err != nil {
			return nil, err
		}
		for _, command := range commands {
			if command.Name == names[operation] {
				size, err := nativeFixtureRequestSize(profile.RequestSize())
				if err != nil {
					return nil, err
				}
				packet := make([]byte, size)
				binary.LittleEndian.PutUint32(packet, size)
				binary.LittleEndian.PutUint32(packet[4:], command.Wire)
				binary.LittleEndian.PutUint32(packet[profile.DataOffset():], value)
				return packet, nil
			}
		}
	case "sssd-nss":
		command, ok := map[string]uint32{"point": 0x12, "group": 0x22, "start": 0x13, "page": 0x14, "end": 0x15}[operation]
		if ok {
			const headerSize, wordSize = 16, 4
			size := uint32(headerSize)
			var body []byte
			if operation == "point" || operation == "group" || operation == "page" {
				body = capacityWord(binary.LittleEndian, value)
				size += wordSize
			}
			packet := make([]byte, headerSize)
			binary.LittleEndian.PutUint32(packet, size)
			binary.LittleEndian.PutUint32(packet[4:], command)
			return append(packet, body...), nil
		}
	case "nslcd":
		action, ok := map[string]uint32{"point": 0x80002, "group": 0x40002, "all": 0x80008}[operation]
		if ok {
			packet := append(capacityWord(binary.BigEndian, protocol.NSLCDVersion), capacityWord(binary.BigEndian, action)...)
			if operation != "all" {
				packet = append(packet, capacityWord(binary.BigEndian, value)...)
			}
			return packet, nil
		}
	case "userdb":
		method, selector := "GetUserRecord", fmt.Sprintf(`,"uid":%d`, value)
		switch operation {
		case "group":
			method, selector = "GetGroupRecord", fmt.Sprintf(`,"gid":%d`, value)
		case "all":
			selector = ""
		case "point":
		default:
			return nil, fmt.Errorf("unknown capacity operation %s/%s", c.kind, operation)
		}
		more := ""
		if operation == "all" {
			more = `,"more":true`
		}
		return []byte(`{"method":"io.systemd.UserDatabase.` + method + `","parameters":{"service":"io.adbind.UserDatabase"` + selector + `}` + more + "}\x00"), nil
	}
	return nil, fmt.Errorf("unknown capacity operation %s/%s", c.kind, operation)
}

func (c *capacityClient) send(operation string, value uint32) error {
	if err := c.connect(); err != nil {
		return err
	}
	if err := c.conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	packet, err := c.packet(operation, value)
	if err != nil {
		return err
	}
	_, err = io.Copy(c.conn, bytes.NewReader(packet))
	return err
}

func (c *capacityClient) receive() ([]byte, error) {
	switch c.kind {
	case "nslcd":
		body, err := io.ReadAll(io.LimitReader(c.reader, int64(protocol.NSLCDMaxResponse)+1))
		closeErr := c.close()
		if len(body) > protocol.NSLCDMaxResponse {
			return nil, errors.New("nslcd capacity reply exceeds bound")
		}
		return body, errors.Join(err, closeErr)
	case "userdb":
		var reply []byte
		for {
			var frame []byte
			for {
				part, err := c.reader.ReadSlice(0)
				if len(part) > protocol.UserDBMaxResponse-len(reply)-len(frame) {
					return nil, errors.New("userdb capacity reply exceeds bound")
				}
				frame = append(frame, part...)
				if err == nil {
					break
				}
				if !errors.Is(err, bufio.ErrBufferFull) {
					return nil, err
				}
			}
			if len(frame) == 0 {
				return nil, io.ErrUnexpectedEOF
			}
			var envelope struct {
				Continues bool `json:"continues"`
			}
			if err := json.Unmarshal(frame[:len(frame)-1], &envelope); err != nil {
				return nil, err
			}
			reply = append(reply, frame...)
			if !envelope.Continues {
				return reply, nil
			}
		}
	default:
		header := make([]byte, 4)
		if _, err := io.ReadFull(c.reader, header); err != nil {
			return nil, err
		}
		length := binary.LittleEndian.Uint32(header)
		if length < 16 || length > (512<<10) {
			return nil, fmt.Errorf("invalid %s capacity frame length %d", c.kind, length)
		}
		reply := make([]byte, length)
		copy(reply, header)
		_, err := io.ReadFull(c.reader, reply[4:])
		return reply, err
	}
}

func capacityNames(kind string, reply []byte, group bool) ([]string, error) {
	switch kind {
	case "winbind":
		if !group {
			count := int(binary.LittleEndian.Uint32(reply[8:]))
			if len(reply) != protocol.NativeWinbindResponseSize+count*1288 {
				return nil, errors.New("native enumeration row count disagrees with payload")
			}
			var names []string
			for index := range count {
				offset := protocol.NativeWinbindResponseSize + index*1288
				name := reply[offset : offset+256]
				end := bytes.IndexByte(name, 0)
				if end < 0 {
					return nil, errors.New("unterminated native enumeration name")
				}
				names = append(names, string(name[:end]))
			}
			return names, nil
		}
		if len(reply) <= protocol.NativeWinbindResponseSize || reply[len(reply)-1] != 0 {
			return nil, errors.New("invalid native member payload")
		}
		names := strings.Split(string(reply[protocol.NativeWinbindResponseSize:len(reply)-1]), ",")
		if int(binary.LittleEndian.Uint32(reply[524:])) != len(names) {
			return nil, errors.New("native member count disagrees with payload")
		}
		return names, nil
	case "sssd-nss":
		if !group {
			return capacitySSSDUserNames(reply)
		}
		if len(reply) < 32 || reply[len(reply)-1] != 0 {
			return nil, errors.New("invalid SSSD group payload")
		}
		fields := strings.Split(string(reply[32:len(reply)-1]), "\x00")
		if len(fields) < 2 || int(binary.LittleEndian.Uint32(reply[28:])) != len(fields)-2 {
			return nil, errors.New("SSSD member count disagrees with payload")
		}
		return fields[2:], nil
	case "userdb":
		var names []string
		for _, frame := range bytes.Split(bytes.TrimSuffix(reply, []byte{0}), []byte{0}) {
			var envelope struct {
				Parameters struct {
					Record struct {
						UserName string   `json:"userName"`
						Members  []string `json:"members"`
					} `json:"record"`
				} `json:"parameters"`
			}
			if err := json.Unmarshal(frame, &envelope); err != nil {
				return nil, err
			}
			if group {
				names = append(names, envelope.Parameters.Record.Members...)
			} else {
				names = append(names, envelope.Parameters.Record.UserName)
			}
		}
		return names, nil
	case "nslcd":
		if len(reply) < 12 {
			return nil, errors.New("truncated nslcd result")
		}
		reader := bytes.NewReader(reply[8:])
		word := func() (uint32, error) {
			var value [4]byte
			_, err := io.ReadFull(reader, value[:])
			return binary.BigEndian.Uint32(value[:]), err
		}
		text := func() (string, error) {
			length, err := word()
			if err != nil || int64(length) > int64(reader.Len()) {
				return "", errors.New("invalid nslcd text length")
			}
			value := make([]byte, int(length))
			_, err = io.ReadFull(reader, value)
			return string(value), err
		}
		var names []string
		for {
			marker, err := word()
			if err != nil {
				return nil, err
			}
			if marker == protocol.NSLCDResultEnd && reader.Len() == 0 {
				return names, nil
			}
			if marker != protocol.NSLCDResultBegin {
				return nil, errors.New("unexpected nslcd result marker")
			}
			name, err := text()
			if err != nil {
				return nil, err
			}
			if _, textErr := text(); textErr != nil {
				return nil, textErr
			}
			if _, wordErr := word(); wordErr != nil {
				return nil, wordErr
			}
			count, err := word()
			if err != nil {
				return nil, err
			}
			if !group {
				names = append(names, name)
				for range 3 {
					if _, err := text(); err != nil {
						return nil, err
					}
				}
				continue
			}
			if int64(count) > int64(reader.Len()/4) {
				return nil, errors.New("invalid nslcd member count")
			}
			for range count {
				member, err := text()
				if err != nil {
					return nil, err
				}
				names = append(names, member)
			}
		}
	}
	return nil, fmt.Errorf("unknown capacity result kind %s", kind)
}

func capacityCheckNames(kind string, names []string, records int) error {
	if len(names) != records {
		return fmt.Errorf("%s returned %d names, expected %d", kind, len(names), records)
	}
	expected := make(map[string]bool, records)
	for index := range records {
		name := fmt.Sprintf("user%04d", index)
		if index == 0 {
			name = "alice"
		}
		if kind == "winbind" {
			name = `EXAMPLE\` + name
		} else {
			name += "@example.test"
		}
		expected[name] = true
	}
	for _, name := range names {
		if !expected[name] {
			return fmt.Errorf("%s returned duplicate or unexpected name %q", kind, name)
		}
		delete(expected, name)
	}
	return nil
}

func (c *capacityClient) exchange(operation string, value uint32) ([]byte, error) {
	if err := c.send(operation, value); err != nil {
		return nil, err
	}
	return c.receive()
}

func (c *capacityClient) success(reply []byte) bool {
	switch c.kind {
	case "winbind":
		return len(reply) >= protocol.NativeWinbindResponseSize && binary.LittleEndian.Uint32(reply[4:]) == 2
	case "sssd-nss":
		return len(reply) >= 16 && binary.LittleEndian.Uint32(reply[8:]) == 0
	case "nslcd":
		return len(reply) >= 16 && binary.BigEndian.Uint32(reply) == 2 &&
			binary.BigEndian.Uint32(reply[8:]) == 1 && binary.BigEndian.Uint32(reply[len(reply)-4:]) == 2
	case "userdb":
		return bytes.Contains(reply, []byte(`"record":`)) && !bytes.Contains(reply, []byte(`"error":`))
	}
	return false
}

func (c *capacityClient) lookup(group bool, records int, generation uint64) (int, error) {
	operation, id, expected := "point", uint32(20001), "alice@example.test"
	if c.kind == "winbind" {
		expected = `EXAMPLE\alice`
	}
	if group {
		operation, id, expected = "group", 21002, "extra@example.test"
		if c.kind == "winbind" {
			expected = `EXAMPLE\extra`
		}
	}
	reply, err := c.exchange(operation, id)
	if err != nil {
		return 0, err
	}
	if !c.success(reply) || !bytes.Contains(reply, []byte(expected)) {
		return 0, fmt.Errorf("%s %s did not return the expected positive identity", c.kind, operation)
	}
	if group {
		names, err := capacityNames(c.kind, reply, true)
		if err != nil {
			return 0, err
		}
		if err := capacityCheckNames(c.kind, names, records); err != nil {
			return 0, err
		}
	} else if !bytes.Contains(reply, []byte(fmt.Sprintf("generation-%d", generation))) {
		return 0, fmt.Errorf("%s returned a stale generation", c.kind)
	}
	return len(reply), nil
}

func capacitySSSDUserNames(reply []byte) ([]string, error) {
	if len(reply) < 24 {
		return nil, errors.New("truncated SSSD enumeration page")
	}
	count := int(binary.LittleEndian.Uint32(reply[16:]))
	body := reply[24:]
	var names []string
	for range count {
		if len(body) < 8 {
			return nil, errors.New("truncated SSSD enumeration IDs")
		}
		body = body[8:]
		for field := range 5 {
			end := bytes.IndexByte(body, 0)
			if end < 0 {
				return nil, errors.New("unterminated SSSD enumeration text")
			}
			if field == 0 {
				names = append(names, string(body[:end]))
			}
			body = body[end+1:]
		}
	}
	if len(body) != 0 {
		return nil, errors.New("SSSD enumeration row count disagrees with payload")
	}
	return names, nil
}

func (c *capacityClient) enumerate(records int) (int, error) {
	if c.kind == "nslcd" || c.kind == "userdb" {
		return c.enumerateComplete(records)
	}
	return c.enumeratePaged(records)
}

func (c *capacityClient) enumerateComplete(records int) (int, error) {
	reply, err := c.exchange("all", 0)
	if err != nil || !c.success(reply) {
		return 0, errors.Join(err, errors.New("complete enumeration did not succeed"))
	}
	names, err := capacityNames(c.kind, reply, false)
	if err != nil {
		return 0, err
	}
	if checkErr := capacityCheckNames(c.kind, names, records); checkErr != nil {
		return 0, checkErr
	}
	return len(reply), nil
}

func (c *capacityClient) enumeratePaged(records int) (int, error) {
	start, err := c.exchange("start", 0)
	if err != nil || !c.success(start) {
		return 0, errors.Join(err, errors.New("enumeration start failed"))
	}
	responseBytes := len(start)
	var names []string
	count := 0
	for {
		page, pageErr := c.exchange("page", 32)
		if pageErr != nil {
			return 0, pageErr
		}
		responseBytes += len(page)
		offset := 16
		if c.kind == "winbind" {
			offset = 8
			if !c.success(page) {
				break
			}
		}
		if len(page) < offset+4 || c.kind == "sssd-nss" && !c.success(page) {
			return 0, errors.New("enumeration failed before EOF")
		}
		n := int(binary.LittleEndian.Uint32(page[offset:]))
		if n == 0 {
			break
		}
		count += n
		if count > records {
			return 0, errors.New("enumeration exceeded dataset")
		}
		pageNames, namesErr := capacityNames(c.kind, page, false)
		if namesErr != nil {
			return 0, namesErr
		}
		names = append(names, pageNames...)
	}
	if count != records {
		return 0, fmt.Errorf("partial enumeration: %d/%d", count, records)
	}
	end, err := c.exchange("end", 0)
	if err != nil || !c.success(end) {
		return 0, errors.Join(err, errors.New("enumeration end failed"))
	}
	responseBytes += len(end)
	if checkErr := capacityCheckNames(c.kind, names, records); checkErr != nil {
		return 0, checkErr
	}
	return responseBytes, nil
}

func capacityLimits() netutil.Limits {
	return netutil.Limits{
		MaxConnections: 16, MaxWorkers: 8, MaxBytes: 64 << 20,
		IOTimeout: time.Second, RequestTimeout: time.Second, ShutdownTimeout: time.Second,
	}
}

func TestLinuxQueryCapacityScenarios(t *testing.T) {
	f := newCapacityRuntime(t, capacityKinds, 32, capacityLimits())
	for _, kind := range capacityKinds {
		t.Run(kind, func(t *testing.T) {
			client := f.client(kind)
			t.Cleanup(func() { closeCapacityClient(t, client) })
			for _, group := range []bool{false, true} {
				if _, err := client.lookup(group, 32, f.generation.Load()); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := client.enumerate(32); err != nil {
				t.Fatal(err)
			}
			if err := f.refresh(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := client.lookup(false, 32, f.generation.Load()); err != nil {
				t.Fatal("refresh retained stale authority", err)
			}
			negative, err := client.exchange("point", 29999)
			if err != nil {
				t.Fatal(err)
			}
			switch kind {
			case "winbind":
				if client.success(negative) {
					t.Fatal("native absence became success")
				}
			case "sssd-nss":
				if !client.success(negative) || len(negative) != 24 || binary.LittleEndian.Uint32(negative[16:]) != 0 {
					t.Fatal("SSSD absence was not zero-count success")
				}
			case "nslcd":
				if len(negative) != 12 || binary.BigEndian.Uint32(negative[8:]) != 2 {
					t.Fatal("nslcd absence was not exact END")
				}
			case "userdb":
				if !bytes.Contains(negative, []byte(`"error":"io.systemd.UserDatabase.NoRecordFound"`)) {
					t.Fatal("userdb absence was not NoRecordFound")
				}
			}
			f.unavailable.Store(true)
			unavailable, err := client.exchange("point", 20001)
			if err != nil {
				t.Fatal("source failure did not produce the qualified wire outcome", err)
			}
			switch kind {
			case "winbind":
				if client.success(unavailable) {
					t.Fatal("unavailable native source became success")
				}
			case "sssd-nss":
				if len(unavailable) != 16 || binary.LittleEndian.Uint32(unavailable[8:]) == 0 {
					t.Fatal("unavailable SSSD source became absence")
				}
			case "nslcd":
				if len(unavailable) != 0 {
					t.Fatal("unavailable nslcd source published partial data or END")
				}
			case "userdb":
				if !bytes.Contains(unavailable, []byte(`"error":"io.systemd.UserDatabase.ServiceNotAvailable"`)) {
					t.Fatal("unavailable userdb source became absence")
				}
			}
			f.unavailable.Store(false)
			closeCapacityClient(t, client)
			if _, err := client.lookup(false, 32, f.generation.Load()); err != nil {
				t.Fatal("source did not recover", err)
			}
			closeCapacityClient(t, client)
			waitLinux(t, func() bool {
				usage := f.engine.observation().Admission
				return usage.Connections == 0 && usage.Workers == 0 && usage.ReservedBytes == 0
			}, "recovered capacity source drain")
			if usage := identityquery.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
				t.Fatal("capacity scenarios leaked snapshots", usage)
			}
		})
	}
}

func TestLinuxQueryCapacityAggregateLimits(t *testing.T) {
	for _, dimension := range []string{"connections", "workers", "bytes"} {
		t.Run(dimension, func(t *testing.T) {
			limits := capacityLimits()
			switch dimension {
			case "connections":
				limits.MaxConnections = 4
			case "workers":
				limits.MaxWorkers = 4
			case "bytes":
				limits.MaxBytes = capacityWorkingBytes
			}
			f := newCapacityRuntime(t, capacityKinds, 2, limits)
			var clients []*capacityClient
			t.Cleanup(func() {
				for _, client := range clients {
					closeCapacityClient(t, client)
				}
			})
			for _, kind := range capacityKinds {
				client := f.client(kind)
				clients = append(clients, client)
				if err := client.connect(); err != nil {
					t.Fatal(err)
				}
			}
			waitLinux(t, func() bool {
				usage := f.engine.observation().Admission
				return usage.Workers == 4 && usage.ReservedBytes == capacityWorkingBytes
			}, "simultaneous cross-family capacity reservation")
			before := f.engine.observation().Admission
			for _, kind := range capacityKinds {
				conn, err := net.DialTimeout("unix", f.paths[kind], time.Second)
				if err != nil {
					t.Fatal(err)
				}
				if connSetReadDeadlineErr := conn.SetReadDeadline(time.Now().Add(time.Second)); connSetReadDeadlineErr != nil {
					t.Fatal(connSetReadDeadlineErr)
				}
				var probe [1]byte
				n, err := conn.Read(probe[:])
				if closeErr := conn.Close(); closeErr != nil {
					t.Fatal(closeErr)
				}
				if n != 0 || !errors.Is(err, io.EOF) {
					t.Fatal("overload was queued or became a wire response", kind, n, err)
				}
			}
			after := f.engine.observation().Admission
			if after.QueueDepth != 0 || after.Workers != 4 || after.ReservedBytes != capacityWorkingBytes ||
				after.RejectedConnections+after.RejectedWork-before.RejectedConnections-before.RejectedWork != 4 ||
				f.calls.Load() != 0 {
				t.Fatal("aggregate limits or rejection-before-provider invariant failed", before, after, f.calls.Load())
			}
			for _, client := range clients {
				closeCapacityClient(t, client)
			}
			waitLinux(t, func() bool { return f.engine.observation().Admission.Workers == 0 }, "overload release")
			for _, kind := range capacityKinds {
				client := f.client(kind)
				if _, err := client.lookup(false, 2, f.generation.Load()); err != nil {
					t.Fatal("overload poisoned subsequent requests", kind, err)
				}
				closeCapacityClient(t, client)
				waitLinux(t, func() bool { return f.engine.observation().Admission.Workers == 0 }, "capacity recovery credit")
			}
		})
	}
}

func TestLinuxQueryCapacityRefreshAndShutdownDuringWork(t *testing.T) {
	base := newCapacityRuntime(t, capacityKinds, 2, capacityLimits())
	for _, action := range []string{"disconnect", "refresh", "shutdown", "deadline"} {
		t.Run(action, func(t *testing.T) {
			f := base
			if action == "deadline" {
				limits := capacityLimits()
				limits.RequestTimeout = 40 * time.Millisecond
				f = newCapacityRuntime(t, capacityKinds, 2, limits)
			}
			gate := &capacityGate{release: make(chan struct{})}
			f.gate.Store(gate)
			defer close(gate.release)
			var clients []*capacityClient
			t.Cleanup(func() {
				for _, client := range clients {
					closeCapacityClient(t, client)
				}
			})
			for _, kind := range capacityKinds {
				client := f.client(kind)
				clients = append(clients, client)
				if err := client.send("point", 20001); err != nil {
					t.Fatal(err)
				}
			}
			waitLinux(t, func() bool { return gate.entered.Load() >= 4 }, "four blocked source owners")
			switch action {
			case "disconnect":
				for _, client := range clients {
					closeCapacityClient(t, client)
				}
			case "refresh":
				if err := f.refresh(t.Context()); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				if err := f.engine.Close(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if action != "disconnect" {
				for _, client := range clients {
					checkCanceledCapacityReply(t, action, client)
					closeCapacityClient(t, client)
				}
			}
			f.gate.Store(nil)
			waitLinux(t, func() bool {
				usage := f.engine.observation().Admission
				return usage.Connections == 0 && usage.Workers == 0 && usage.ReservedBytes == 0 && f.engine.manager.Status().Retired == 0
			}, "all source, connection and retired-generation owners")
			if action != "shutdown" {
				for _, kind := range capacityKinds {
					client := f.client(kind)
					if _, err := client.lookup(false, 2, f.generation.Load()); err != nil {
						t.Fatal("cancellation poisoned source or admission", kind, err)
					}
					closeCapacityClient(t, client)
				}
			}
		})
	}
}

func checkCanceledCapacityReply(t *testing.T, action string, client *capacityClient) {
	t.Helper()
	reply, err := client.receive()
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		t.Fatal("cancellation did not finish with a bounded protocol outcome", action, client.kind, err)
	}
	if client.success(reply) || bytes.Contains(reply, []byte("alice")) {
		t.Fatal("canceled/retired source published a positive identity", action, client.kind)
	}
	if len(reply) == 0 {
		return
	}
	switch client.kind {
	case "sssd-nss":
		if len(reply) != 16 || binary.LittleEndian.Uint32(reply[8:]) == 0 {
			t.Fatal("canceled source became SSSD absence", action, reply)
		}
	case "userdb":
		if !bytes.Contains(reply, []byte(`"error":"io.systemd.UserDatabase.ServiceNotAvailable"`)) {
			t.Fatal("canceled source became userdb absence", action, reply)
		}
	case "nslcd":
		t.Fatal("canceled nslcd source published partial output", action, reply)
	}
}

func TestLinuxQueryCapacityResponseValidation(t *testing.T) {
	body := bytes.NewReader(bytes.Repeat([]byte{'x'}, 2*protocol.UserDBMaxResponse))
	client := &capacityClient{kind: "userdb", reader: bufio.NewReader(body)}
	if _, err := client.receive(); err == nil || !strings.Contains(err.Error(), "exceeds bound") {
		t.Fatal("unterminated userdb response bypassed the aggregate read bound", err)
	}
	if consumed := body.Size() - int64(body.Len()); consumed > protocol.UserDBMaxResponse+4096 {
		t.Fatal("userdb capacity client read past its bounded lookahead", consumed)
	}
	for _, kind := range capacityKinds {
		name := "alice@example.test"
		if kind == "winbind" {
			name = `EXAMPLE\alice`
		}
		if err := capacityCheckNames(kind, []string{name, name}, 2); err == nil {
			t.Fatal("duplicate names hid an omitted record", kind)
		}
	}
}

func TestLinuxQueryCapacityRepeatedMixedWork(t *testing.T) {
	f := newCapacityRuntime(t, capacityKinds, 32, capacityLimits())
	runtime.GC()
	before, err := stats.Process()
	if err != nil {
		t.Fatal(err)
	}
	results := make(chan error, len(capacityKinds))
	start := make(chan struct{})
	for _, kind := range capacityKinds {
		go func() {
			client := f.client(kind)
			var resultErr error
			defer func() { results <- errors.Join(resultErr, client.close()) }()
			<-start
			for index := range 16 {
				var err error
				if index%4 == 3 {
					_, err = client.enumerate(32)
				} else {
					_, err = client.lookup(index%4 == 2, 32, f.generation.Load())
				}
				if err != nil {
					resultErr = fmt.Errorf("%s cycle %d: %w", kind, index, err)
					return
				}
			}
		}()
	}
	close(start)
	for range capacityKinds {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	waitLinux(t, func() bool {
		usage := f.engine.observation().Admission
		after, err := stats.Process()
		if err != nil {
			t.Fatal(err)
		}
		return usage.Connections == 0 && usage.Workers == 0 && usage.ReservedBytes == 0 &&
			after.FDs <= before.FDs && after.Goroutines <= before.Goroutines
	}, "mixed workload admission, descriptors and goroutines returning to baseline")
	if usage := identityquery.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
		t.Fatal("mixed workload leaked enumeration snapshots", usage)
	}
}

func TestLinuxQueryCapacitySlowReaderIsolation(t *testing.T) {
	f := newCapacityRuntimeWithPayload(t, capacityKinds, 384, 990, capacityLimits())
	probe := f.client("userdb")
	size, err := probe.enumerate(384)
	closeCapacityClient(t, probe)
	if err != nil || size < 384<<10 || size > protocol.UserDBMaxResponse {
		t.Fatal("slow-reader fixture did not produce a complete near-capacity stream", size, err)
	}
	t.Logf("validated slow-reader stream: %d bytes", size)
	waitLinux(t, func() bool { return f.engine.observation().Admission.Workers == 0 }, "slow-reader preflight drain")
	for _, action := range []string{"disconnect", "refresh", "shutdown"} {
		t.Run(action, func(t *testing.T) {
			before := f.calls.Load()
			slow := f.client("userdb")
			defer closeCapacityClient(t, slow)
			if err := slow.send("all", 0); err != nil {
				t.Fatal(err)
			}
			waitLinux(t, func() bool { return f.calls.Load()-before >= 3*384+1 }, "slow-reader source preflight")
			for _, kind := range capacityKinds[:3] {
				client := f.client(kind)
				_, err := client.lookup(false, 384, f.generation.Load())
				closeCapacityClient(t, client)
				if err != nil {
					t.Fatal("slow reader blocked an unrelated adapter", kind, err)
				}
			}
			switch action {
			case "disconnect":
				if err := slow.close(); err != nil {
					t.Fatal(err)
				}
			case "refresh":
				if err := f.refresh(t.Context()); err != nil {
					t.Fatal(err)
				}
				if err := slow.close(); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
				defer cancel()
				if err := f.engine.Close(ctx); err != nil {
					t.Fatal(err)
				}
			}
			waitLinux(t, func() bool {
				usage := f.engine.observation().Admission
				return usage.Connections == 0 && usage.Workers == 0 && usage.ReservedBytes == 0 &&
					f.engine.manager.Status().Retired == 0
			}, "slow-reader output and retired-generation drain")
			if usage := identityquery.EnumerationUsage(); usage.Leases != 0 || usage.Bytes != 0 {
				t.Fatal("slow reader leaked enumeration ownership", usage)
			}
		})
	}
}

func BenchmarkQueryCapacityParallel(b *testing.B) {
	f := newCapacityRuntime(b, capacityKinds, 16, capacityLimits())
	beforeProcess, err := stats.Process()
	if err != nil {
		b.Fatal(err)
	}
	type result struct {
		err     error
		bytes   int
		buckets [64]uint64
	}
	results := make([]result, len(capacityKinds))
	calls := f.calls.Load()
	var workers sync.WaitGroup
	b.ReportAllocs()
	b.ResetTimer()
	for worker, kind := range capacityKinds {
		workers.Go(func() {
			client := f.client(kind)
			defer closeCapacityClient(b, client)
			for index := worker; index < b.N; index += len(capacityKinds) {
				start := time.Now()
				size, clientLookupErr := client.lookup(false, 16, f.generation.Load())
				if clientLookupErr != nil {
					results[worker].err = clientLookupErr
					return
				}
				results[worker].bytes += size
				results[worker].buckets[min(bits.Len64(uint64(max(time.Since(start).Nanoseconds(), 1))), 63)]++
			}
		})
	}
	workers.Wait()
	b.StopTimer()
	var buckets [64]uint64
	totalBytes := 0
	for _, result := range results {
		if result.err != nil {
			b.Fatal(result.err)
		}
		totalBytes += result.bytes
		for index, count := range result.buckets {
			buckets[index] += count
		}
	}
	waitLinux(b, func() bool {
		usage := f.engine.observation().Admission
		return usage.Workers == 0 && usage.Connections == 0 && usage.ReservedBytes == 0 && usage.QueueDepth == 0
	}, "four-worker mixed benchmark drain")
	reportCapacityPercentiles(b, buckets)
	b.ReportMetric(float64(totalBytes)/float64(b.N), "reply-B/op")
	b.ReportMetric(float64(f.calls.Load()-calls)/float64(b.N), "source-calls/op")
	b.ReportMetric(float64(len(capacityKinds)), "clients")
	afterProcess, err := stats.Process()
	if err != nil {
		b.Fatal(err)
	}
	b.ReportMetric((afterProcess.UserCPUSeconds-beforeProcess.UserCPUSeconds+
		afterProcess.SystemCPUSeconds-beforeProcess.SystemCPUSeconds)*1e9/float64(b.N), "workload-drain-CPU-ns/op")
	b.ReportMetric(float64(afterProcess.FDs), "drained-FDs")
	b.ReportMetric(float64(afterProcess.Goroutines), "drained-goroutines")
}

func BenchmarkQueryCapacity(b *testing.B) {
	for _, kind := range capacityKinds {
		for _, scenario := range []struct {
			name    string
			records int
		}{{"warm", 16}, {"reconnect", 16}, {"refresh", 16}, {"group256", 256}, {"enumeration128", 128}} {
			b.Run(kind+"/"+scenario.name, func(b *testing.B) {
				f := newCapacityRuntime(b, []string{kind}, scenario.records, capacityLimits())
				client := f.client(kind)
				defer closeCapacityClient(b, client)
				if _, err := client.lookup(false, scenario.records, f.generation.Load()); err != nil {
					b.Fatal(err)
				}
				before, err := stats.Process()
				if err != nil {
					b.Fatal(err)
				}
				peak := before
				calls := f.calls.Load()
				var buckets [64]uint64
				var responseBytes int
				b.ReportAllocs()
				b.ResetTimer()
				for index := 0; index < b.N; index++ {
					start := time.Now()
					switch scenario.name {
					case "refresh":
						if fRefreshErr := f.refresh(b.Context()); fRefreshErr != nil {
							b.Fatal(fRefreshErr)
						}
					case "reconnect":
						if clientCloseErr := client.close(); clientCloseErr != nil {
							b.Fatal(clientCloseErr)
						}
					}
					if strings.HasPrefix(scenario.name, "enumeration") {
						responseBytes, err = client.enumerate(scenario.records)
					} else {
						responseBytes, err = client.lookup(strings.HasPrefix(scenario.name, "group"), scenario.records, f.generation.Load())
					}
					if err != nil {
						b.Fatal(err)
					}
					buckets[min(bits.Len64(uint64(max(time.Since(start).Nanoseconds(), 1))), 63)]++
					if index%64 == 0 {
						sample, statsProcessErr := stats.Process()
						if statsProcessErr != nil {
							b.Fatal(statsProcessErr)
						}
						peak.RSSBytes = max(peak.RSSBytes, sample.RSSBytes)
						peak.HeapBytes = max(peak.HeapBytes, sample.HeapBytes)
						peak.FDs = max(peak.FDs, sample.FDs)
						peak.Goroutines = max(peak.Goroutines, sample.Goroutines)
						if usage := f.engine.observation().Admission; usage.ReservedBytes > f.engine.cfg.ServiceLimits.MaxBytes || usage.QueueDepth != 0 {
							b.Fatal("capacity measurement exceeded configured admission", usage)
						}
					}
				}
				b.StopTimer()
				if clientCloseErr := client.close(); clientCloseErr != nil {
					b.Fatal(clientCloseErr)
				}
				waitLinux(b, func() bool {
					usage := f.engine.observation().Admission
					return usage.Workers == 0 && usage.Connections == 0 && usage.ReservedBytes == 0 && f.engine.manager.Status().Retired == 0
				}, "capacity peer drain")
				after, err := stats.Process()
				if err != nil {
					b.Fatal(err)
				}
				reportCapacityPercentiles(b, buckets)
				b.ReportMetric(float64(f.calls.Load()-calls)/float64(b.N), "source-calls/op")
				b.ReportMetric(float64(responseBytes), "reply-B")
				b.ReportMetric(float64(peak.RSSBytes), "sampled-RSS-B")
				b.ReportMetric(float64(peak.HeapBytes), "sampled-heap-B")
				b.ReportMetric(float64(peak.FDs), "sampled-FDs")
				b.ReportMetric(float64(peak.Goroutines), "sampled-goroutines")
				b.ReportMetric(float64(after.FDs), "drained-FDs")
				b.ReportMetric(float64(after.Goroutines), "drained-goroutines")
				b.ReportMetric(float64(after.HeapBytes), "drained-heap-B")
				b.ReportMetric((after.UserCPUSeconds-before.UserCPUSeconds+
					after.SystemCPUSeconds-before.SystemCPUSeconds)*1e9/float64(b.N), "workload-drain-CPU-ns/op")
			})
		}
	}
}
