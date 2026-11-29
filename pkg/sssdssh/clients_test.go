//go:build linux

package sssdssh

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/sshkeys"
)

type sshReceiptFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

type sshStockReceipt struct {
	Profile     string           `json:"profile"`
	ImageID     string           `json:"image_id"`
	ELFClass    int              `json:"elf_class"`
	Executables []sshReceiptFile `json:"executables"`
	Libraries   []sshReceiptFile `json:"libraries"`
}

type sshSourceReceipt struct {
	Schema  int `json:"schema"`
	Sources []struct {
		Commit   string           `json:"commit"`
		Version  string           `json:"version"`
		Profiles []string         `json:"profiles"`
		Files    []sshReceiptFile `json:"files"`
	} `json:"sources"`
	Clients []sshStockReceipt `json:"stock_clients"`
}

type sshStockRequest struct {
	command             uint32
	flags               uint32
	name, alias, domain string
}

type sshConcurrentGate struct {
	entered chan bool
	release chan struct{}
}

type sshObservedConn struct {
	net.Conn
	pending  []byte
	observed chan<- sshStockRequest
	t        *testing.T
}

func (conn *sshObservedConn) Read(buffer []byte) (int, error) {
	n, err := conn.Conn.Read(buffer)
	conn.pending = append(conn.pending, buffer[:n]...)
	for len(conn.pending) >= 16 {
		size := binary.LittleEndian.Uint32(conn.pending)
		if size < 16 || size > 8<<20 {
			conn.t.Error("stock client sent invalid frame size")
			break
		}
		if len(conn.pending) < int(size) {
			break
		}
		packet := conn.pending[:size]
		command := binary.LittleEndian.Uint32(packet[4:])
		body := bytes.NewReader(packet[16:])
		word := func() uint32 {
			var value uint32
			if readErr := binary.Read(body, binary.LittleEndian, &value); readErr != nil {
				conn.t.Error("stock client sent truncated request", readErr)
			}
			return value
		}
		text := func(empty bool) string {
			length := word()
			if empty && length == 0 {
				return ""
			}
			if length == 0 || length > 8<<20 || body.Len() < int(length) {
				conn.t.Error("stock client sent invalid string length")
				return ""
			}
			data := make([]byte, length)
			if _, readErr := io.ReadFull(body, data); readErr != nil {
				conn.t.Error("stock client sent truncated string", readErr)
				return ""
			}
			if data[len(data)-1] != 0 || bytes.IndexByte(data[:len(data)-1], 0) >= 0 {
				conn.t.Error("stock client sent non-terminated/embedded-NUL string")
			}
			return string(data[:len(data)-1])
		}
		switch command {
		case 1:
			if word() != 0 || body.Len() != 0 {
				conn.t.Error("stock SSH version request differs from zero")
			}
		default:
			request := sshStockRequest{command: command, flags: word()}
			request.name = text(false)
			if request.flags&1 != 0 {
				request.alias = text(false)
			}
			if request.flags&2 != 0 {
				request.domain = text(true)
			}
			if request.flags&^uint32(3) != 0 || body.Len() != 0 {
				conn.t.Error("stock SSH request has unknown flags/trailing bytes")
			}
			conn.observed <- request
		}
		conn.pending = conn.pending[size:]
	}
	return n, err
}

func sshReadReceipt(t *testing.T, path string) sshSourceReceipt {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var receipt sshSourceReceipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestSSSDSSHSourceReceipt(t *testing.T) {
	receipt := sshReadReceipt(t, "../protocol/testdata/query_profiles/sssd_ssh_sources.json")
	data, err := os.ReadFile("../protocol/testdata/query_profiles/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Profiles []struct {
			ID     string
			Source struct {
				Commit, Version string
				HeaderSHA256    string `json:"header_sha256"`
			} `json:"sssd_source"`
		}
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatal(err)
	}
	validHash := func(value string, size int) bool {
		raw, err := hex.DecodeString(value)
		return err == nil && len(raw) == size
	}
	seen, commits := map[string]bool{}, map[string]bool{}
	for _, source := range receipt.Sources {
		if !validHash(source.Commit, 20) || commits[source.Commit] {
			t.Fatal("invalid/duplicate source commit")
		}
		commits[source.Commit] = true
		hashes := map[string]string{}
		for _, file := range source.Files {
			if !validHash(file.SHA256, 32) || hashes[file.Path] != "" {
				t.Fatal("invalid/duplicate source digest")
			}
			hashes[file.Path] = file.SHA256
		}
		for _, path := range []string{
			"src/sss_client/ssh/sss_ssh_client.c", "src/sss_client/ssh/sss_ssh_client.h",
			"src/sss_client/ssh/sss_ssh_authorizedkeys.c", "src/sss_client/ssh/sss_ssh_knownhostsproxy.c",
			"src/sss_client/sss_cli.h", "src/sss_client/common.c", "src/util/sss_ssh.h",
			"src/util/sss_ssh.c", "src/responder/ssh/ssh_cmd.c", "src/responder/ssh/ssh_protocol.c",
			"src/responder/ssh/ssh_reply.c", "src/responder/ssh/ssh_private.h", "src/responder/common/responder_cmd.c",
		} {
			if hashes[path] == "" {
				t.Fatal("missing independent SSH protocol evidence", path)
			}
		}
		for _, id := range source.Profiles {
			matched := false
			for _, profile := range catalog.Profiles {
				if profile.ID == id {
					matched = source.Commit == profile.Source.Commit && source.Version == profile.Source.Version &&
						hashes["src/sss_client/sss_cli.h"] == profile.Source.HeaderSHA256
				}
			}
			if !matched || seen[id] {
				t.Fatal("source/catalog mismatch or duplicate", id)
			}
			seen[id] = true
		}
	}
	clients := map[string]bool{}
	for _, client := range receipt.Clients {
		if !seen[client.Profile] || clients[client.Profile] || !strings.HasPrefix(client.ImageID, "sha256:") ||
			!validHash(strings.TrimPrefix(client.ImageID, "sha256:"), 32) ||
			(client.ELFClass != 1 && client.ELFClass != 2) ||
			(client.Profile == "debian12-i386") != (client.ELFClass == 1) {
			t.Fatal("invalid stock client ABI/image", client.Profile)
		}
		paths := map[string]bool{}
		executables := map[string]bool{}
		for _, file := range client.Executables {
			executables[filepath.Base(file.Path)] = true
		}
		for _, file := range append(append([]sshReceiptFile{}, client.Executables...), client.Libraries...) {
			if !filepath.IsAbs(file.Path) || paths[file.Path] || !validHash(file.SHA256, 32) {
				t.Fatal("invalid/duplicate stock executable or library receipt", file.Path)
			}
			paths[file.Path] = true
		}
		if !executables["sss_ssh_authorizedkeys"] || !executables["sss_ssh_knownhostsproxy"] ||
			len(client.Executables) < 2 || len(client.Libraries) == 0 {
			t.Fatal("incomplete stock runtime closure")
		}
		clients[client.Profile] = true
	}
	if receipt.Schema != 1 || len(commits) != 7 || len(seen) != len(protocol.SSSDProfiles()) || len(clients) != len(seen) {
		t.Fatal("SSH receipts must cover seven source commits and eight stock profiles")
	}
}

func sshCheckFile(t *testing.T, file sshReceiptFile, class int) {
	t.Helper()
	data, err := os.ReadFile(file.Path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != file.SHA256 {
		t.Fatal("stock runtime differs from pinned hash", file.Path)
	}
	if class != 0 && (len(data) < 5 || string(data[:4]) != "\x7fELF" || int(data[4]) != class) {
		t.Fatal("stock executable has wrong ELF ABI", file.Path)
	}
}

func TestStockSSSDSSHMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_SSSD_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("requires immutable isolated stock SSSD client inventory")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory struct {
		Tuples []struct {
			ID      string `json:"id"`
			ImageID string `json:"image_id"`
		} `json:"tuples"`
	}
	if decodeErr := json.Unmarshal(data, &inventory); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	receiptPath, err := filepath.Abs("../protocol/testdata/query_profiles/sssd_ssh_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	receipt := sshReadReceipt(t, receiptPath)
	if len(inventory.Tuples) != len(receipt.Clients) || len(receipt.Clients) != 8 {
		t.Fatal("incomplete stock matrix")
	}
	root := os.Getenv("ADBIND_SSSD_SSH_CLIENT_DIRECTORY")
	if root == "" {
		root = filepath.Join(filepath.Dir(path), "..", "lq064-clients")
	}
	root, err = filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	work, err := os.MkdirTemp(".", ".ssh-stock-")
	if err != nil {
		t.Fatal(err)
	}
	defer func(dir string) {
		if removeErr := os.RemoveAll(dir); removeErr != nil {
			t.Errorf("remove SSH fixture directory: %v", removeErr)
		}
	}(work)
	work, err = filepath.Abs(work)
	if err != nil {
		t.Fatal(err)
	}
	binaryPath := filepath.Join(work, "sssd-ssh.test")
	buildArgs, cgo := []string{"test", "-c"}, "0"
	if os.Getenv("ADBIND_SSSD_SSH_RACE") == "1" {
		buildArgs, cgo = append(buildArgs, "-race"), "1"
	}
	buildArgs = append(buildArgs, "-o", binaryPath, ".")
	build := exec.CommandContext(t.Context(), "go", buildArgs...)
	build.Env = append(os.Environ(), "CGO_ENABLED="+cgo, "GOTMPDIR="+work)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build SSH fixture: %v: %s", err, output)
	}
	for _, client := range receipt.Clients {
		t.Run(client.Profile, func(t *testing.T) {
			matches := 0
			for _, tuple := range inventory.Tuples {
				if tuple.ID == client.Profile && tuple.ImageID == client.ImageID {
					matches++
				}
			}
			if matches != 1 {
				t.Fatal("stock image is missing, duplicated or mutable")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none", "--read-only",
				"--tmpfs", "/work:exec,mode=1777", "--tmpfs", "/var/lib/sss:mode=0755",
			)
			command.Args = append(command.Args, "--env", "ADBIND_SSSD_SSH_CONTAINER="+client.Profile)
			type mount struct{ source, target string }
			mounts := []mount{
				{source: binaryPath, target: "/candidate"},
				{source: receiptPath, target: "/ssh-receipt.json"},
			}
			if client.ELFClass == 1 {
				mounts = append(mounts, mount{source: filepath.Join(root, client.Profile), target: "/restored"})
			}
			for _, bind := range mounts {
				if !filepath.IsAbs(bind.source) || strings.ContainsAny(bind.source, ",\"\r\n\x00") {
					t.Fatalf("invalid Docker bind source: %q", bind.source)
				}
				command.Args = append(command.Args, "--mount", "type=bind,src="+bind.source+",dst="+bind.target+",readonly")
			}
			if client.ELFClass == 1 {
				command.Args = append(command.Args, "--env", "LD_LIBRARY_PATH=/restored/usr/lib/i386-linux-gnu/sssd")
			}
			command.Args = append(command.Args, "--",
				client.ImageID, "/candidate", "-test.run", "^TestStockSSSDSSHContainer$", "-test.v", "-test.timeout=90s")
			output, err := command.CombinedOutput()
			t.Logf("profile=%s image=%s ELF=%d\n%s", client.Profile, client.ImageID, client.ELFClass, output)
			if err != nil {
				t.Fatalf("stock SSH qualification failed: %v", err)
			}
		})
	}
}

func sshFixtureKeys(t *testing.T) [][]byte {
	t.Helper()
	ed := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var keys [][]byte
	for _, key := range []any{ed, ec.Public()} {
		pub, err := ssh.NewPublicKey(key)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, pub.Marshal())
	}
	return keys
}

func sshMaximumKeys(t *testing.T) [][]byte {
	t.Helper()
	if sshkeys.MaxKeys != 64 {
		t.Fatal("maximum-key qualification must be updated for a changed bound")
	}
	keys, seen := make([][]byte, 0, 64), make(map[string]bool)
	for index := 0; index < 64; index++ {
		seed := sha256.Sum256(fmt.Appendf(nil, "sssd-ssh-maximum-key-%d", index))
		key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed[:]).Public())
		if err != nil {
			t.Fatal(err)
		}
		raw := key.Marshal()
		if seen[string(raw)] {
			t.Fatal("maximum-key fixture must contain distinct valid public keys")
		}
		seen[string(raw)] = true
		keys = append(keys, raw)
	}
	slices.SortFunc(keys, bytes.Compare)
	return keys
}

func sshExpectedOutput(t *testing.T, keys [][]byte, prefix string) []byte {
	t.Helper()
	var output bytes.Buffer
	for _, raw := range keys {
		key, err := ssh.ParsePublicKey(raw)
		if err != nil {
			t.Fatal(err)
		}
		if prefix != "" {
			output.WriteString(prefix + " ")
		}
		fmt.Fprintf(&output, "%s %s\n", key.Type(), base64.StdEncoding.EncodeToString(raw))
	}
	return output.Bytes()
}

func TestSSSDSSHIndependentWireMatrix(t *testing.T) {
	keys := sshFixtureKeys(t)
	unused, backend := querytest.New(t)
	unused.Retire()
	for _, profile := range protocol.SSSDProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			service, err := identityquery.New([]identityquery.Scope{{
				DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Primary: true,
				Open: func(ctx context.Context) (identityquery.Backend, func() error) {
					view := *backend
					view.Context = ctx
					return &view, func() error { return ctx.Err() }
				},
				DatabaseCheckpoint: func(ctx context.Context) (func(context.Context) error, error) {
					return func(ctx context.Context) error { return ctx.Err() }, ctx.Err()
				},
				SSHUsers: func(ctx context.Context) ([]sshkeys.Record, error) {
					return []sshkeys.Record{
						{Name: "alice", Keys: keys},
						{Name: "keyless"},
						{Name: "collision", Keys: keys[:1]},
					}, ctx.Err()
				},
				SSHHosts: func(ctx context.Context) ([]sshkeys.Record, error) {
					return []sshkeys.Record{
						{Name: "localhost", Aliases: []string{"127.0.0.1"}, Keys: keys[1:]},
						{Name: "collision", Keys: keys[1:]},
					}, ctx.Err()
				},
			}})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Retire()
			var failure atomic.Pointer[identityquery.Error]
			responder, err := New(profile.ID(), func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
				if failed := failure.Load(); failed != nil {
					return failed
				}
				return read(ctx, service)
			}, netutil.Limits{})
			if err != nil {
				t.Fatal(err)
			}
			sshIndependentWireControls(t, responder, keys, &failure)
		})
	}
}

// This fixture tests the protocol, not caller authorization. Its socket exists
// only in the container; production UID policy belongs to the shared owner.
func TestStockSSSDSSHContainer(t *testing.T) {
	id := os.Getenv("ADBIND_SSSD_SSH_CONTAINER")
	if id == "" {
		t.Skip("isolated stock SSH helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("must never bind the host SSH responder socket")
	}
	receipt := sshReadReceipt(t, "/ssh-receipt.json")
	var client sshStockReceipt
	for _, candidate := range receipt.Clients {
		if candidate.Profile == id {
			client = candidate
		}
	}
	if client.Profile == "" {
		t.Fatal("unknown stock profile")
	}
	for _, file := range client.Executables {
		sshCheckFile(t, file, client.ELFClass)
	}
	for _, file := range client.Libraries {
		sshCheckFile(t, file, 0)
	}
	keys := sshFixtureKeys(t)
	maximumKeys := sshMaximumKeys(t)
	if len(keys) != 2 {
		t.Fatalf("SSH fixture key count = %d, want 2", len(keys))
	}
	unused, backend := querytest.New(t)
	unused.Retire()
	var reads atomic.Int64
	var providerFailure atomic.Bool
	var wireFailure atomic.Pointer[identityquery.Error]
	var invalid atomic.Int32
	var oversized atomic.Bool
	var maximum atomic.Bool
	var concurrent atomic.Pointer[sshConcurrentGate]
	makeService := func(userEnabled, hostEnabled bool) *identityquery.Service {
		scope := identityquery.Scope{
			DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Primary: true,
			Open: func(ctx context.Context) (identityquery.Backend, func() error) {
				view := *backend
				view.Context = ctx
				return &view, func() error { return ctx.Err() }
			},
			DatabaseCheckpoint: func(ctx context.Context) (func(context.Context) error, error) {
				return func(ctx context.Context) error { return ctx.Err() }, ctx.Err()
			},
		}
		provider := func(host bool) func(context.Context) ([]sshkeys.Record, error) {
			return func(ctx context.Context) ([]sshkeys.Record, error) {
				reads.Add(1)
				if gate := concurrent.Load(); gate != nil {
					select {
					case gate.entered <- host:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
					select {
					case <-gate.release:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
				if providerFailure.Load() {
					return nil, errors.New("directory unavailable")
				}
				if oversized.Load() {
					large := make([][]byte, sshkeys.MaxKeys+1)
					for index := range large {
						large[index] = bytes.Clone(keys[0])
						binary.BigEndian.PutUint32(large[index][len(large[index])-4:], uint32(index))
					}
					return []sshkeys.Record{{Name: "alice", Keys: large}}, nil
				}
				if bad := invalid.Load(); bad != 0 {
					raw := [][]byte{[]byte("not a public key")}
					switch bad {
					case 2:
						raw = [][]byte{[]byte("-----BEGIN OPENSSH PRIVATE KEY-----")}
					case 3:
						raw = [][]byte{[]byte("restrict ssh-ed25519 AAAA")}
					case 4:
						public, err := ssh.ParsePublicKey(keys[0])
						if err != nil {
							return nil, err
						}
						raw = [][]byte{ssh.MarshalAuthorizedKey(public)}
					}
					return []sshkeys.Record{{Name: "alice", Keys: keys}, {Name: "malformed", Keys: raw}}, nil
				}
				if maximum.Load() {
					record := sshkeys.Record{Name: "alice", Keys: maximumKeys}
					if host {
						record.Name, record.Aliases = "localhost", []string{"127.0.0.1"}
					}
					return []sshkeys.Record{record}, ctx.Err()
				}
				if host {
					return []sshkeys.Record{
						{Name: "localhost", Aliases: []string{"127.0.0.1"}, Keys: keys[1:]},
						{Name: "collision", Keys: keys[1:]},
					}, ctx.Err()
				}
				return []sshkeys.Record{
					{Name: "alice", Keys: keys},
					{Name: "keyless"},
					{Name: "collision", Keys: keys[:1]},
				}, ctx.Err()
			}
		}
		if userEnabled {
			scope.SSHUsers = provider(false)
		}
		if hostEnabled {
			scope.SSHHosts = provider(true)
		}
		service, err := identityquery.New([]identityquery.Scope{scope})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(service.Retire)
		return service
	}
	var current atomic.Pointer[identityquery.Service]
	current.Store(makeService(true, true))
	responder, err := New(id, func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		if failed := wireFailure.Load(); failed != nil {
			return failed
		}
		return read(ctx, current.Load())
	}, netutil.Limits{RequestTimeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if responder.ConnectionReservation() != 8<<20 {
		t.Fatal("unexpected SSH reservation")
	}
	stateRoot, openErr := os.OpenRoot("/var")
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if closeErr := stateRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	if mkdirErr := stateRoot.MkdirAll("lib/sss/pipes", 0o755); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	listener, err := net.Listen("unix", "/var/lib/sss/pipes/ssh")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer func() {
		if err := listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Error(err)
		}
	}()
	observed := make(chan sshStockRequest, 64)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() {
					if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
						t.Error(err)
					}
				}()
				_ = responder.Serve(ctx, &sshObservedConn{Conn: conn, observed: observed, t: t})
			}()
		}
	}()
	tool := func(name string) string {
		for _, file := range client.Executables {
			if filepath.Base(file.Path) == name {
				return file.Path
			}
		}
		return ""
	}
	stockCommand := func(ctx context.Context, path string, args []string) *exec.Cmd {
		switch {
		case slices.Equal(args, []string{"alice"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "alice")
		case slices.Equal(args, []string{"-d", "EXAMPLE", "alice"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "-d", "EXAMPLE", "alice")
		case slices.Equal(args, []string{"alice@example.test"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "alice@example.test")
		case slices.Equal(args, []string{`EXAMPLE\alice`}):
			return exec.CommandContext(ctx, path, "--debug", "9", `EXAMPLE\alice`)
		case slices.Equal(args, []string{"keyless"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "keyless")
		case slices.Equal(args, []string{"absent"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "absent")
		case slices.Equal(args, []string{"-d", "unknown.test", "alice"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "-d", "unknown.test", "alice")
		case slices.Equal(args, []string{"-d", "unknown.test", "alice@example.test"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "-d", "unknown.test", "alice@example.test")
		case slices.Equal(args, []string{"localhost"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "localhost")
		case slices.Equal(args, []string{"collision"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "collision")
		case slices.Equal(args, []string{"-k", "localhost"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "-k", "localhost")
		case slices.Equal(args, []string{"-d", "example.test", "localhost"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "-d", "example.test", "localhost")
		case slices.Equal(args, []string{"-d", "example.test", "-k", "localhost"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "-d", "example.test", "-k", "localhost")
		case slices.Equal(args, []string{"-d", "example.test", "127.0.0.1"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "-d", "example.test", "127.0.0.1")
		case slices.Equal(args, []string{"-d", "example.test", "-k", "127.0.0.1"}):
			return exec.CommandContext(ctx, path, "--debug", "9", "-d", "example.test", "-k", "127.0.0.1")
		default:
			return nil
		}
	}
	var wantErrno uint32
	run := func(name string, success bool, wantKeys [][]byte, args ...string) {
		t.Helper()
		cmd := stockCommand(ctx, tool(name), args)
		if cmd == nil {
			t.Fatalf("unsupported stock SSH query %s %q", name, args)
		}
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		output, err := cmd.Output()
		if (err == nil) != success {
			t.Fatalf("%s %q: %v stderr=%s stdout=%s", name, args, err, stderr.String(), output)
		}
		if wantErrno != 0 && !strings.Contains(stderr.String(), fmt.Sprintf("failed (%d):", wantErrno)) {
			t.Fatalf("stock client did not preserve errno %d: %s", wantErrno, stderr.String())
		}
		select {
		case request := <-observed:
			command, flags := uint32(0xe1), uint32(2)
			if name != "sss_ssh_authorizedkeys" {
				command, flags = 0xe2, 3
			}
			domain := ""
			for index := 0; index < len(args)-1; index++ {
				if args[index] == "-d" {
					domain = args[index+1]
				}
			}
			if request.command != command || request.flags != flags || request.domain != domain {
				t.Fatalf("independent stock request observation: got %+v command=%#x flags=%d domain=%q", request, command, flags, domain)
			}
			if command == 0xe2 && (request.name != "localhost" || request.alias != args[len(args)-1]) {
				t.Fatalf("unexpected stock host canonicalization/alias: %+v", request)
			}
			if command == 0xe1 && request.name != args[len(args)-1] {
				t.Fatalf("stock client changed requested account: %+v", request)
			}
		default:
			t.Fatalf("%s exited without issuing a genuine SSH query; stderr=%s", name, stderr.String())
		}
		prefix := ""
		if name == "sss_ssh_knownhosts" {
			prefix = args[len(args)-1]
		}
		if expected := sshExpectedOutput(t, wantKeys, prefix); !bytes.Equal(output, expected) {
			t.Fatalf("wrong exact key projection: got %q want %q", output, expected)
		}
	}
	run("sss_ssh_authorizedkeys", true, keys, "alice")
	run("sss_ssh_authorizedkeys", true, keys, "-d", "EXAMPLE", "alice")
	run("sss_ssh_authorizedkeys", true, keys, "alice@example.test")
	run("sss_ssh_authorizedkeys", true, keys, "EXAMPLE\\alice")
	run("sss_ssh_authorizedkeys", true, nil, "keyless")
	run("sss_ssh_authorizedkeys", false, nil, "absent")
	run("sss_ssh_authorizedkeys", false, nil, "-d", "unknown.test", "alice")
	run("sss_ssh_authorizedkeys", false, nil, "-d", "unknown.test", "alice@example.test")
	run("sss_ssh_authorizedkeys", false, nil, "localhost")
	run("sss_ssh_authorizedkeys", true, keys[:1], "collision")
	hostTool, hostArgs, hostErrorSuccess := "sss_ssh_knownhostsproxy", []string{"-k", "localhost"}, true
	if tool("sss_ssh_knownhosts") != "" {
		hostTool, hostArgs, hostErrorSuccess = "sss_ssh_knownhosts", []string{"localhost"}, false
	}
	hostQualifiedArgs := append([]string{"-d", "example.test"}, hostArgs...)
	run(hostTool, true, keys[1:], hostQualifiedArgs...)
	hostAliasArgs := append([]string{}, hostQualifiedArgs...)
	hostAliasArgs[len(hostAliasArgs)-1] = "127.0.0.1"
	run(hostTool, true, keys[1:], hostAliasArgs...)
	maximum.Store(true)
	run("sss_ssh_authorizedkeys", true, maximumKeys, "alice")
	run(hostTool, true, maximumKeys, hostQualifiedArgs...)
	maximum.Store(false)

	concurrentCtx, concurrentCancel := context.WithTimeout(ctx, 5*time.Second)
	defer concurrentCancel()
	gate := &sshConcurrentGate{entered: make(chan bool, 2), release: make(chan struct{})}
	concurrent.Store(gate)
	type concurrentResult struct {
		host           bool
		output, stderr []byte
		err            error
	}
	results := make(chan concurrentResult, 2)
	for _, query := range []struct {
		host bool
		name string
		args []string
	}{
		{false, "sss_ssh_authorizedkeys", []string{"-d", "EXAMPLE", "alice"}},
		{true, hostTool, hostQualifiedArgs},
	} {
		command := stockCommand(concurrentCtx, tool(query.name), query.args)
		if command == nil {
			t.Fatalf("unsupported concurrent stock SSH query %s %q", query.name, query.args)
		}
		go func() {
			var stderr bytes.Buffer
			command.Stderr = &stderr
			output, err := command.Output()
			results <- concurrentResult{host: query.host, output: output, stderr: stderr.Bytes(), err: err}
		}()
	}
	arrived, overlap := map[bool]bool{}, true
	for range 2 {
		select {
		case host := <-gate.entered:
			arrived[host] = true
		case <-concurrentCtx.Done():
			overlap = false
		}
	}
	close(gate.release)
	concurrent.Store(nil)
	completed := []concurrentResult{<-results, <-results}
	if !overlap || len(arrived) != 2 {
		t.Fatalf("real user and host lookups did not overlap at their source barriers: arrived=%v results=%+v", arrived, completed)
	}
	for _, result := range completed {
		expectedKeys, prefix := keys, ""
		if result.host {
			expectedKeys = keys[1:]
			if hostTool == "sss_ssh_knownhosts" {
				prefix = "localhost"
			}
		}
		if result.err != nil || !bytes.Equal(result.output, sshExpectedOutput(t, expectedKeys, prefix)) {
			t.Fatalf("concurrent stock query cross-talk/failure: host=%t err=%v stdout=%q stderr=%s",
				result.host, result.err, result.output, result.stderr)
		}
	}
	requests := make(map[uint32]sshStockRequest)
	for range 2 {
		select {
		case request := <-observed:
			if _, duplicate := requests[request.command]; duplicate {
				t.Fatal("concurrent stock queries substituted the same endpoint command")
			}
			requests[request.command] = request
		default:
			t.Fatal("concurrent stock process completed without a genuine observed request")
		}
	}
	if requests[0xe1] != (sshStockRequest{command: 0xe1, flags: 2, name: "alice", domain: "EXAMPLE"}) ||
		requests[0xe2] != (sshStockRequest{command: 0xe2, flags: 3, name: "localhost", alias: "localhost", domain: "example.test"}) {
		t.Fatalf("concurrent stock request qualifiers crossed: %+v", requests)
	}
	for _, control := range []struct {
		code  identityquery.Code
		errno uint32
	}{
		{identityquery.Unavailable, 5},
		{identityquery.Denied, 13},
		{identityquery.Busy, 11},
		{identityquery.TooLarge, 90},
		{identityquery.Unsupported, 95},
	} {
		wireFailure.Store(&identityquery.Error{Code: control.code, Cause: errors.New("injected source failure")})
		wantErrno = control.errno
		run("sss_ssh_authorizedkeys", false, nil, "alice")
		// Legacy proxy deliberately treats lookup errors as empty successful output.
		run(hostTool, hostErrorSuccess, nil, hostArgs...)
	}
	wantErrno = 0
	wireFailure.Store(nil)
	providerFailure.Store(true)
	wantErrno = 5
	run("sss_ssh_authorizedkeys", false, nil, "alice")
	run(hostTool, hostErrorSuccess, nil, hostArgs...)
	wantErrno = 0
	providerFailure.Store(false)
	for mode := int32(1); mode <= 4; mode++ {
		invalid.Store(mode)
		run("sss_ssh_authorizedkeys", false, nil, "alice")
	}
	invalid.Store(0)
	oversized.Store(true)
	wantErrno = 90
	run("sss_ssh_authorizedkeys", false, nil, "alice")
	wantErrno = 0
	oversized.Store(false)
	current.Store(makeService(false, true))
	wantErrno = 95
	run("sss_ssh_authorizedkeys", false, nil, "alice")
	wantErrno = 0
	run(hostTool, true, keys[1:], hostArgs...)
	current.Store(makeService(true, false))
	wantErrno = 95
	run(hostTool, hostErrorSuccess, nil, hostArgs...)
	wantErrno = 0
	run("sss_ssh_authorizedkeys", true, keys, "alice")
	if reads.Load() == 0 {
		t.Fatal("stock fixture never queried source")
	}
	bits := 64
	if client.ELFClass == 1 {
		bits = 32
	}
	t.Logf("qualified original ELF%d authorizedkeys + host tools; maximum keys=64; overlapping user/host lookups=true; source reads=%d", bits, reads.Load())
}

// Deliberately independent framing: no production parser, encoder or constants.
func sshIndependentWireControls(t *testing.T, responder *Responder, keys [][]byte, failure *atomic.Pointer[identityquery.Error]) {
	t.Helper()
	request := func(flags uint32, name, alias, domain string) []byte {
		var body bytes.Buffer
		put := func(n uint32) { _ = binary.Write(&body, binary.LittleEndian, n) }
		text := func(s string) { put(querytest.WireSize32(t, len(s), 1)); body.WriteString(s); body.WriteByte(0) }
		put(flags)
		text(name)
		if flags&1 != 0 {
			text(alias)
		}
		if flags&2 != 0 {
			if domain == "" {
				put(0)
			} else {
				text(domain)
			}
		}
		return body.Bytes()
	}
	call := func(command uint32, body []byte, want uint32) []byte {
		t.Helper()
		left, right := net.Pipe()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		defer func() {
			if err := left.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
				t.Error(err)
			}
		}()
		defer func() {
			if err := right.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
				t.Error(err)
			}
		}()
		go func() { _ = responder.Serve(ctx, right) }()
		_ = left.SetDeadline(time.Now().Add(3 * time.Second))
		frame := func(cmd uint32, data []byte) (uint32, []byte) {
			t.Helper()
			header := make([]byte, 16)
			binary.LittleEndian.PutUint32(header, querytest.WireSize32(t, len(data), 16))
			binary.LittleEndian.PutUint32(header[4:], cmd)
			if _, err := left.Write(append(header, data...)); err != nil {
				t.Fatal(err)
			}
			if _, err := io.ReadFull(left, header); err != nil {
				t.Fatal(err)
			}
			size := binary.LittleEndian.Uint32(header)
			if size < 16 || size > 8<<20 || binary.LittleEndian.Uint32(header[4:]) != cmd || binary.LittleEndian.Uint32(header[12:]) != 0 {
				t.Fatal("invalid independent reply frame")
			}
			reply := make([]byte, int(size)-16)
			if _, err := io.ReadFull(left, reply); err != nil {
				t.Fatal(err)
			}
			return binary.LittleEndian.Uint32(header[8:]), reply
		}
		status, version := frame(1, []byte{0, 0, 0, 0})
		if status != 0 || !bytes.Equal(version, []byte{0, 0, 0, 0}) {
			t.Fatal("SSH protocol version must be zero")
		}
		status, reply := frame(command, body)
		if status != want {
			t.Fatalf("command=%#x body=%x status=%d want=%d", command, body, status, want)
		}
		if want != 0 && len(reply) != 0 {
			t.Fatal("failed query leaked a reply body")
		}
		return reply
	}
	replyKeys := func(body []byte, expected [][]byte, canonical string) {
		t.Helper()
		reader := bytes.NewReader(body)
		word := func() uint32 {
			var n uint32
			if err := binary.Read(reader, binary.LittleEndian, &n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		count, reserved := word(), word()
		if count != querytest.WireSize32(t, len(expected), 0) || reserved != 0 {
			t.Fatalf("bad key count/reserved %x", body)
		}
		for _, key := range expected {
			if word() != 0 {
				t.Fatal("nonzero result flags")
			}
			name := make([]byte, word())
			if _, err := io.ReadFull(reader, name); err != nil || len(name) == 0 || name[len(name)-1] != 0 {
				t.Fatal("invalid result name")
			}
			if string(name) != canonical+"\x00" {
				t.Fatalf("unexpected result canonical name: %q want %q", name, canonical)
			}
			raw := make([]byte, word())
			if _, err := io.ReadFull(reader, raw); err != nil || !bytes.Equal(raw, key) {
				t.Fatal("reply is not raw SSH public blob")
			}
		}
		if reader.Len() != 0 {
			t.Fatal("trailing reply bytes")
		}
	}
	replyKeys(call(0xe1, request(0, "alice", "", ""), 0), keys, "alice@example.test")
	replyKeys(call(0xe1, request(2, "alice", "", "EXAMPLE"), 0), keys, "alice@example.test")
	call(0xe1, request(3, "alice", "localhost", "EXAMPLE"), 22)
	call(0xe1, request(1, "alice", "unconfigured.example.test", ""), 22)
	replyKeys(call(0xe1, request(2, "keyless", "", ""), 0), nil, "")
	replyKeys(call(0xe1, request(2, "collision", "", ""), 0), keys[:1], "collision@example.test")
	call(0xe1, request(2, "absent", "", ""), 2)
	replyKeys(call(0xe2, request(3, "localhost", "127.0.0.1", "example.test"), 0), keys[1:], "localhost")
	replyKeys(call(0xe2, request(2, "127.0.0.1", "", ""), 0), keys[1:], "localhost")
	replyKeys(call(0xe2, request(2, "collision", "", ""), 0), keys[1:], "collision")
	call(0xe2, request(3, "localhost", "unverified.example.test", ""), 22)
	call(0xe2, request(2, "unverified.example.test", "", ""), 2)
	call(0xe2, request(3, "localhost", "collision", ""), 22)
	call(0xe2, request(2, "alice", "", ""), 2)
	call(0xe1, request(2, "alice@example.test", "", "unknown.test"), 22)
	call(0xe1, request(4, "alice", "", ""), 22)
	call(0xe1, []byte{2, 0, 0, 0, 0, 0, 0, 0}, 22)
	call(0xe1, []byte{2, 0, 0, 0, 255, 255, 255, 255}, 22)
	call(0xe1, request(2, "alice\x00hidden", "", ""), 22)
	call(0xe1, request(2, "alice\xff", "", ""), 22)
	call(0x11, []byte("alice\x00"), 95)
	call(0xf1, nil, 95)
	for code, errno := range map[identityquery.Code]uint32{
		identityquery.Unavailable: 5, identityquery.Denied: 13, identityquery.Busy: 11,
		identityquery.TooLarge: 90, identityquery.Unsupported: 95,
	} {
		failure.Store(&identityquery.Error{Code: code, Cause: fmt.Errorf("wire errno control %d", errno)})
		call(0xe1, request(2, "alice", "", ""), errno)
	}
	failure.Store(nil)
}

// readFixtureFile lets the test select its fixture directory explicitly without
// letting the filename resolve outside that directory through a symlink.
func readFixtureFile(t testing.TB, path string) ([]byte, error) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := root.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}()
	return root.ReadFile(filepath.Base(path))
}
