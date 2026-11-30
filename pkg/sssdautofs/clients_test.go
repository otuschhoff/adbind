//go:build linux

package sssdautofs

import (
	"bufio"
	"context"
	"crypto/sha256"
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
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
)

type autofsStockClient struct {
	Profile  string `json:"profile"`
	ImageID  string `json:"image_id"`
	Path     string `json:"path"`
	SHA256   string `json:"sha256"`
	ELFClass int    `json:"elf_class"`
}

type autofsSourceReceipt struct {
	Schema  int `json:"schema"`
	Sources []struct {
		Commit, Version string
		Profiles        []string
		Files           []struct{ Path, SHA256 string }
	} `json:"sources"`
	SharedFiles []struct {
		Path, SHA256 string
		Commits      []string
	} `json:"shared_source_files"`
	Clients []autofsStockClient `json:"stock_clients"`
}

func readAutofsReceipt(t *testing.T, path string) autofsSourceReceipt {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var receipt autofsSourceReceipt
	if err := json.Unmarshal(data, &receipt); err != nil {
		t.Fatal(err)
	}
	return receipt
}

func TestSSSDAutofsSourceReceipt(t *testing.T) {
	const root = "../protocol/testdata/query_profiles/"
	receipt := readAutofsReceipt(t, root+"sssd_autofs_sources.json")
	data, err := os.ReadFile(root + "catalog.json")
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
	seen, commits := map[string]bool{}, map[string]bool{}
	for _, source := range receipt.Sources {
		commit, err := hex.DecodeString(source.Commit)
		if err != nil || len(commit) != 20 || commits[source.Commit] {
			t.Fatal("invalid or duplicate frozen autofs source commit")
		}
		commits[source.Commit] = true
		hashes := map[string]string{}
		for _, file := range source.Files {
			digest, err := hex.DecodeString(file.SHA256)
			if err != nil || len(digest) != 32 || hashes[file.Path] != "" {
				t.Fatal("invalid or duplicate source digest")
			}
			hashes[file.Path] = file.SHA256
		}
		for _, path := range []string{
			"src/sss_client/autofs/sss_autofs.c", "src/sss_client/autofs/sss_autofs_private.h",
			"src/sss_client/sss_cli.h", "src/sss_client/common.c", "src/responder/autofs/autofssrv_cmd.c",
		} {
			if hashes[path] == "" {
				t.Fatal("missing independent autofs client/encoder/dispatch/transport evidence", path)
			}
		}
		for _, id := range source.Profiles {
			if seen[id] {
				t.Fatal("duplicate autofs source profile", id)
			}
			matched := false
			for _, profile := range catalog.Profiles {
				if profile.ID == id {
					matched = profile.Source.Commit == source.Commit && profile.Source.Version == source.Version &&
						profile.Source.HeaderSHA256 == hashes["src/sss_client/sss_cli.h"]
				}
			}
			if !matched {
				t.Fatal("autofs evidence differs from immutable profile catalog", id)
			}
			seen[id] = true
		}
	}
	clients := map[string]bool{}
	commonEncoder := false
	for _, file := range receipt.SharedFiles {
		digest, err := hex.DecodeString(file.SHA256)
		if err != nil || len(digest) != 32 {
			t.Fatal("invalid shared responder encoder hash")
		}
		qualified := map[string]bool{}
		for _, commit := range file.Commits {
			if !commits[commit] || qualified[commit] {
				t.Fatal("unknown/duplicate shared responder source commit")
			}
			qualified[commit] = true
		}
		if file.Path == "src/responder/common/responder_cmd.c" && len(qualified) == len(commits) {
			commonEncoder = true
		}
	}
	if !commonEncoder {
		t.Fatal("absence/error encoder evidence must cover every frozen commit")
	}
	for _, client := range receipt.Clients {
		digest, err := hex.DecodeString(client.SHA256)
		image, imageErr := hex.DecodeString(strings.TrimPrefix(client.ImageID, "sha256:"))
		if err != nil || len(digest) != 32 || imageErr != nil || len(image) != 32 ||
			!strings.HasPrefix(client.ImageID, "sha256:") || !filepath.IsAbs(client.Path) ||
			(client.ELFClass != 1 && client.ELFClass != 2) || clients[client.Profile] || !seen[client.Profile] {
			t.Fatal("invalid or unqualified stock autofs module", client.Profile)
		}
		if (client.Profile == "debian12-i386") != (client.ELFClass == 1) {
			t.Fatal("stock autofs module must match the frozen caller ABI", client.Profile)
		}
		clients[client.Profile] = true
	}
	if receipt.Schema != 1 || len(commits) != 7 || len(seen) != len(protocol.SSSDProfiles()) || len(clients) != len(seen) {
		t.Fatal("incomplete seven-commit/eight-profile autofs qualification")
	}
}

func verifyAutofsDigest(t *testing.T, path string, client autofsStockClient) {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(data)
	if hex.EncodeToString(digest[:]) != client.SHA256 || len(data) < 5 ||
		string(data[:4]) != "\x7fELF" || int(data[4]) != client.ELFClass {
		t.Fatal("stock autofs library differs from its original hash/ABI receipt", path)
	}
}

func TestStockSSSDAutofsMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_SSSD_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("requires hash-pinned isolated stock SSSD client inventory")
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
	receiptPath, err := filepath.Abs("../protocol/testdata/query_profiles/sssd_autofs_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	receipt := readAutofsReceipt(t, receiptPath)
	if len(inventory.Tuples) != len(protocol.SSSDProfiles()) {
		t.Fatal("incomplete isolated client matrix")
	}
	moduleRoot := os.Getenv("ADBIND_SSSD_AUTOFS_CLIENT_DIRECTORY")
	if moduleRoot == "" {
		moduleRoot = filepath.Join(filepath.Dir(path), "..", "lq063-clients")
	}
	moduleRoot, err = filepath.Abs(moduleRoot)
	if err != nil {
		t.Fatal(err)
	}
	work, err := os.MkdirTemp(".", ".autofs-stock-")
	if err != nil {
		t.Fatal(err)
	}
	work, err = filepath.Abs(work)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if removeErr := os.RemoveAll(work); removeErr != nil {
			t.Errorf("remove autofs fixture directory: %v", removeErr)
		}
	}()
	binary := filepath.Join(work, "sssd-autofs.test")
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", "sssd-autofs.test", "..")
	build.Dir = work
	build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOTMPDIR="+work)
	if output, buildErr := build.CombinedOutput(); buildErr != nil {
		t.Fatalf("build isolated autofs fixture: %v: %s", buildErr, output)
	}
	source, err := filepath.Abs("testdata/sss_autofs_client.c")
	if err != nil {
		t.Fatal(err)
	}
	for _, profile := range protocol.SSSDProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			var client autofsStockClient
			count, imageCount := 0, 0
			for _, candidate := range receipt.Clients {
				if candidate.Profile == profile.ID() {
					client = candidate
					count++
				}
			}
			for _, tuple := range inventory.Tuples {
				if tuple.ID == profile.ID() && tuple.ImageID == client.ImageID {
					imageCount++
				}
			}
			if count != 1 || imageCount != 1 {
				t.Fatal("missing/duplicate/mutable original autofs client image")
			}
			module := filepath.Join(moduleRoot, profile.ID(), "libsss_autofs.so")
			verifyAutofsDigest(t, module, client)
			ctx, cancel := context.WithTimeout(t.Context(), 100*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none")
			command.Args = append(command.Args, "--env", "ADBIND_SSSD_AUTOFS_CONTAINER="+profile.ID())
			for _, bind := range []struct{ source, target string }{
				{source: binary, target: "/candidate"},
				{source: source, target: "/autofs-client.c"},
				{source: module, target: "/autofs-module.so"},
				{source: receiptPath, target: "/autofs-receipt.json"},
			} {
				if !filepath.IsAbs(bind.source) || strings.ContainsAny(bind.source, ",\"\r\n\x00") {
					t.Fatalf("invalid Docker bind source: %q", bind.source)
				}
				command.Args = append(command.Args, "--mount", "type=bind,src="+bind.source+",dst="+bind.target+",readonly")
			}
			command.Args = append(command.Args, "--",
				client.ImageID, "/candidate", "-test.run", "^TestStockSSSDAutofsContainer$", "-test.v", "-test.timeout=90s")
			output, err := command.CombinedOutput()
			t.Logf("stock autofs profile=%s image=%s library=%s\n%s", profile.ID(), client.ImageID, client.SHA256, output)
			if err != nil {
				t.Fatalf("stock autofs oracle rejected responder: %v", err)
			}
		})
	}
}

func TestStockSSSDAutofsContainer(t *testing.T) {
	id := os.Getenv("ADBIND_SSSD_AUTOFS_CONTAINER")
	if id == "" {
		t.Skip("isolated stock-autofs helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("must never bind the host autofs socket")
	}
	receipt := readAutofsReceipt(t, "/autofs-receipt.json")
	var client autofsStockClient
	for _, candidate := range receipt.Clients {
		if candidate.Profile == id {
			client = candidate
		}
	}
	if client.Profile == "" {
		t.Fatal("unknown isolated autofs profile")
	}
	verifyAutofsDigest(t, "/autofs-module.so", client)
	for _, dir := range []string{"/var/lib/sss", "/var/lib/sss/pipes", "/work"} {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(root.Chmod(".", 0o755), root.Close()); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", "/autofs-client.c", "-ldl", "-o", "/work/autofs-client"}
	if client.ELFClass == 1 {
		args = append([]string{"-m32"}, args...)
	}
	compile := exec.CommandContext(t.Context(), "/usr/bin/gcc", args...)
	compile.Env = append(os.Environ(), "TMPDIR=/work")
	if output, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile independent stock-autofs caller: %v: %s", err, output)
	}
	executable, err := os.ReadFile("/work/autofs-client")
	if err != nil || len(executable) < 5 || string(executable[:4]) != "\x7fELF" || int(executable[4]) != client.ELFClass {
		t.Fatal("autofs caller has wrong ABI", err)
	}
	unused, backend := querytest.New(t)
	unused.Retire()
	var failure atomic.Pointer[identityquery.Error]
	var oversized atomic.Int32
	var invalid atomic.Bool
	var wireStatus atomic.Uint32
	var epoch atomic.Uint64
	var rootPeers, userPeers, reads, borrows atomic.Int64
	maps := []automountmap.Map{
		{Name: "auto.bulk"},
		{Name: "auto.empty"},
		{Name: "auto.Case", Entries: []automountmap.Entry{
			{Key: "MiXeD", Information: "-fstype=nfs server:/mixed"},
			{Key: "*", Information: "-fstype=nfs server:/wild/&"},
			{Key: "+auto.extra", Information: "-fstype=nfs server:/include"},
		}},
		{Name: "auto.master", Entries: []automountmap.Entry{{Key: "/home", Information: "auto.bulk"}}},
	}
	for index := 0; index < 1030; index++ {
		maps[0].Entries = append(maps[0].Entries, automountmap.Entry{
			Key: fmt.Sprintf("k%04d", index), Information: fmt.Sprintf("-fstype=nfs server:/export/%04d", index),
		})
	}
	loadMaps := func(ctx context.Context) ([]automountmap.Map, error) {
		reads.Add(1)
		if failed := failure.Load(); failed != nil {
			return nil, failed
		}
		if invalid.Load() {
			return []automountmap.Map{{Name: "auto.bulk", Entries: []automountmap.Entry{
				{Key: "bad\x00key", Information: "server:/bad"},
			}}}, nil
		}
		if oversized.Load() == 1 {
			entries := make([]automountmap.Entry, 12)
			for index := range entries {
				entries[index] = automountmap.Entry{
					Key: fmt.Sprintf("large%02d", index), Information: "server:/" + strings.Repeat("x", 48<<10),
				}
			}
			return []automountmap.Map{{Name: "auto.bulk", Entries: entries}}, nil
		}
		if oversized.Load() == 2 {
			entries := make([]automountmap.Entry, 4097)
			for index := range entries {
				entries[index] = automountmap.Entry{Key: fmt.Sprintf("k%04d", index), Information: "server:/large"}
			}
			return []automountmap.Map{{Name: "auto.bulk", Entries: entries}}, nil
		}
		return maps, ctx.Err()
	}
	makeService := func(enabled bool) *identityquery.Service {
		t.Helper()
		scope := identityquery.Scope{
			DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Primary: true,
			Open: func(ctx context.Context) (identityquery.Backend, func() error) {
				view := *backend
				view.Context = ctx
				return &view, func() error { return ctx.Err() }
			},
			DatabaseCheckpoint: func(ctx context.Context) (func(context.Context) error, error) {
				start := epoch.Load()
				return func(ctx context.Context) error {
					if ctxErr := ctx.Err(); ctxErr != nil {
						return ctxErr
					}
					if epoch.Load() != start {
						return ldapattr.ErrIdentityChanged
					}
					return nil
				}, ctx.Err()
			},
		}
		if enabled {
			scope.Automount = loadMaps
		}
		service, serviceErr := identityquery.New([]identityquery.Scope{scope})
		if serviceErr != nil {
			t.Fatal(serviceErr)
		}
		t.Cleanup(service.Retire)
		return service
	}
	var current atomic.Pointer[identityquery.Service]
	current.Store(makeService(true))
	borrow := func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		borrows.Add(1)
		peer, ok := server.QueryPeerFromContext(ctx)
		if !ok || peer.PID <= 0 {
			t.Error("autofs request lost kernel peer credentials")
		}
		switch peer.UID {
		case 0:
			rootPeers.Add(1)
		case 65534:
			userPeers.Add(1)
		}
		return read(ctx, current.Load())
	}
	responder, err := New(id, borrow, netutil.Limits{RequestTimeout: 300 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	endpoints, err := server.PrepareQueryEndpoints(nil, []server.QueryEndpoint{{
		Name: "sss-autofs", Kind: "sssd-autofs", Profile: id, Path: "/var/lib/sss/pipes/autofs", Mode: 0o666,
		Adapter: server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: func(ctx context.Context, conn net.Conn) error {
			if status := wireStatus.Load(); status != 0 {
				return autofsErrnoControl(conn, status)
			}
			return responder.Serve(ctx, conn)
		}},
	}}, netutil.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- endpoints.Run(ctx) }()
	defer func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	command := func(uid uint32, mode string, errno syscall.Errno) *exec.Cmd {
		var proc *exec.Cmd
		switch mode {
		case "full":
			proc = exec.CommandContext(ctx, "/work/autofs-client", "/autofs-module.so", "full", "0")
		case "failure":
			proc = exec.CommandContext(ctx, "/work/autofs-client", "/autofs-module.so", "failure")
			proc.Args = append(proc.Args, strconv.Itoa(int(errno)))
		case "legacy-failure":
			proc = exec.CommandContext(ctx, "/work/autofs-client", "/autofs-module.so", "legacy-failure", "2")
		default:
			panic("unknown autofs oracle mode: " + mode)
		}
		if uid != 0 {
			proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		}
		return proc
	}
	run := func(t *testing.T, uid uint32, mode string, errno syscall.Errno) {
		t.Helper()
		output, err := command(uid, mode, errno).CombinedOutput()
		t.Logf("stock autofs uid=%d mode=%s want=%d: %s", uid, mode, errno, output)
		if err != nil {
			t.Fatalf("stock autofs oracle: %v", err)
		}
	}
	t.Run("independent-stock-errno-controls", func(t *testing.T) {
		defer wireStatus.Store(0)
		for _, errno := range []uint32{
			uint32(syscall.EIO), uint32(syscall.EACCES), uint32(syscall.EAGAIN), uint32(syscall.EOVERFLOW),
			uint32(syscall.EMSGSIZE), uint32(syscall.ENOSYS), uint32(syscall.ENOTSUP),
			uint32(syscall.ETIMEDOUT), uint32(syscall.EHOSTDOWN),
		} {
			wireStatus.Store(errno)
			run(t, 65534, "failure", syscall.Errno(errno))
		}
		wireStatus.Store(uint32(syscall.EHOSTDOWN))
		run(t, 65534, "legacy-failure", syscall.ENOENT)
	})
	for _, uid := range []uint32{0, 65534} {
		run(t, uid, "full", 0)
	}
	t.Run("concurrent-processes", func(t *testing.T) {
		for _, uid := range []uint32{0, 65534, 65534} {
			t.Run(fmt.Sprint(uid), func(t *testing.T) {
				t.Parallel()
				run(t, uid, "full", 0)
			})
		}
	})
	if rootPeers.Load() == 0 || userPeers.Load() == 0 || reads.Load() == 0 || borrows.Load() == 0 {
		t.Fatal("both privilege levels and the real provider must be observed")
	}
	for _, test := range []struct {
		mode  string
		reads int64
	}{
		{"lost-reconnect", 2},
		{"lost-end", 3},
	} {
		t.Run(test.mode, func(t *testing.T) {
			for _, uid := range []uint32{0, 65534} {
				before := reads.Load()
				run(t, uid, test.mode, syscall.EAGAIN)
				if got := reads.Load() - before; got != test.reads {
					t.Fatalf("lost indexed lease must not read a fresh source: uid=%d got=%d want=%d", uid, got, test.reads)
				}
			}
		})
	}
	for _, test := range []struct {
		name string
		code identityquery.Code
		want syscall.Errno
	}{
		{"outage", identityquery.Unavailable, syscall.EIO},
		{"denied", identityquery.Denied, syscall.EACCES},
		{"busy", identityquery.Busy, syscall.EAGAIN},
		{"too-large", identityquery.TooLarge, syscall.EMSGSIZE},
		{"deadline", identityquery.Deadline, syscall.ETIMEDOUT},
	} {
		t.Run(test.name, func(t *testing.T) {
			failure.Store(&identityquery.Error{Code: test.code, Cause: errors.New(test.name)})
			defer failure.Store(nil)
			for _, uid := range []uint32{0, 65534} {
				run(t, uid, "failure", test.want)
			}
		})
	}
	for _, mode := range []int32{1, 2} {
		t.Run(fmt.Sprintf("snapshot-bound-%d", mode), func(t *testing.T) {
			oversized.Store(mode)
			defer oversized.Store(0)
			run(t, 0, "failure", syscall.EMSGSIZE)
		})
	}
	t.Run("invalid-source-projection", func(t *testing.T) {
		invalid.Store(true)
		defer invalid.Store(false)
		run(t, 0, "failure", syscall.EIO)
	})
	// Drain the entire stock 512-entry buffer before invalidating its fence.
	hold := func(t *testing.T, mode string, errno syscall.Errno, change func()) {
		t.Helper()
		proc := command(65534, mode, errno)
		stdin, err := proc.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := proc.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		var stderr strings.Builder
		proc.Stderr = &stderr
		if err := proc.Start(); err != nil {
			t.Fatal(err)
		}
		scanner := bufio.NewScanner(stdout)
		if !scanner.Scan() || scanner.Text() != "ready" {
			_ = stdin.Close()
			_ = proc.Wait()
			t.Fatalf("stock stale lease never became ready: %s", stderr.String())
		}
		change()
		_, writeErr := stdin.Write([]byte("\n"))
		_ = stdin.Close()
		for scanner.Scan() {
			t.Log(scanner.Text())
		}
		waitErr := proc.Wait()
		if writeErr != nil || scanner.Err() != nil || waitErr != nil {
			t.Fatalf("stock stale-generation oracle: write=%v scan=%v wait=%v stderr=%s", writeErr, scanner.Err(), waitErr, stderr.String())
		}
	}
	t.Run("stale-source-checkpoint", func(t *testing.T) {
		hold(t, "hold", syscall.EAGAIN, func() { epoch.Add(1) })
	})
	t.Run("retired-generation", func(t *testing.T) {
		hold(t, "hold", syscall.EAGAIN, func() {
			current.Swap(makeService(true)).Retire()
		})
	})
	t.Run("existing-context-outage", func(t *testing.T) {
		defer failure.Store(nil)
		hold(t, "hold-outage", syscall.EIO, func() {
			failure.Store(&identityquery.Error{Code: identityquery.Unavailable, Cause: errors.New("outage after SET")})
		})
	})
	current.Store(makeService(false))
	before := reads.Load()
	t.Run("disabled-source", func(t *testing.T) {
		run(t, 0, "failure", syscall.ENOTSUP)
		run(t, 65534, "failure", syscall.ENOTSUP)
	})
	if reads.Load() != before {
		t.Fatal("disabled autofs source read its provider")
	}
	current.Store(makeService(true))
	run(t, 65534, "full", 0)
}

// This intentionally does not use production framing/dispatch: it measures the
// stock library's errno policy separately from the candidate's error mapping.
func autofsErrnoControl(conn net.Conn, status uint32) error {
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		return err
	}
	for {
		var header [16]byte
		if _, err := io.ReadFull(conn, header[:]); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		length := binary.LittleEndian.Uint32(header[:4])
		if length < 16 || length > 1<<20 {
			return errors.New("invalid independent control request size")
		}
		if _, err := io.CopyN(io.Discard, conn, int64(length-16)); err != nil {
			return err
		}
		command := binary.LittleEndian.Uint32(header[4:8])
		binary.LittleEndian.PutUint32(header[:4], 16)
		binary.LittleEndian.PutUint32(header[8:12], status)
		if command == 1 {
			binary.LittleEndian.PutUint32(header[:4], 20)
			binary.LittleEndian.PutUint32(header[8:12], 0)
		}
		if _, err := conn.Write(header[:]); err != nil {
			return err
		}
		if command == 1 {
			if _, err := conn.Write([]byte{1, 0, 0, 0}); err != nil {
				return err
			}
		}
	}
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
