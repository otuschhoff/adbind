//go:build linux

package sssdquery

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"slices"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/persist"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/subidranges"
)

const subIDClientReceiptPath = "../protocol/testdata/query_profiles/sssd_subid_clients.json"

type subIDPackageProof struct {
	Archive, SHA256, Method string
	Signers                 []string
	Evidence                clientBinary
}

type subIDStockTuple struct {
	ID               string                  `json:"id"`
	ImageID          string                  `json:"image_id"`
	Status           string                  `json:"status"`
	HeadersDirectory string                  `json:"headers_directory"`
	Binaries         map[string]clientBinary `json:"binaries"`
	Packages         []subIDPackageProof     `json:"packages"`
	OldAPI           bool                    `json:"old_api"`
}

type subIDStockInventory struct {
	Schema           int               `json:"schema"`
	ResultsDirectory string            `json:"results_directory"`
	Tuples           []subIDStockTuple `json:"tuples"`
}

func subIDRaceSetting(settings []debug.BuildSetting) bool {
	for _, setting := range settings {
		if setting.Key == "-race" {
			return setting.Value == "true"
		}
	}
	return false
}

type subIDWireCounts struct {
	positive, absent, failed atomic.Int64
}

type subIDObservedConn struct {
	net.Conn
	t       *testing.T
	counts  *subIDWireCounts
	pending []byte
}

func (c *subIDObservedConn) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	c.pending = append(c.pending, data[:n]...)
	for len(c.pending) >= 16 {
		length := binary.LittleEndian.Uint32(c.pending)
		if length < 16 || length > 1<<20 {
			c.t.Error("candidate wrote invalid NSS packet length", length)
			c.pending = nil
			break
		}
		if len(c.pending) < int(length) {
			break
		}
		frame := c.pending[:length]
		c.pending = c.pending[length:]
		if binary.LittleEndian.Uint32(frame[4:]) != 0x130 {
			continue
		}
		if binary.LittleEndian.Uint32(frame[12:]) != 0 {
			c.t.Error("candidate subid response has nonzero reserved header")
		}
		if binary.LittleEndian.Uint32(frame[8:]) != 0 {
			c.counts.failed.Add(1)
			if len(frame) != 16 {
				c.t.Error("subid errno reply must have no body")
			}
			continue
		}
		if len(frame) == 24 && binary.LittleEndian.Uint64(frame[16:]) == 0 {
			c.counts.absent.Add(1)
			continue
		}
		want := []uint32{1, 1, 2147487744, 65536, 3221233664, 32768}
		if len(frame) != 40 {
			c.t.Error("subid success must be exactly one complete pair or the original [0,0] absence", len(frame))
			continue
		}
		for i, value := range want {
			if actual := binary.LittleEndian.Uint32(frame[16+4*i:]); actual != value {
				c.t.Errorf("subid success word %d = %d, want %d", i, actual, value)
			}
		}
		c.counts.positive.Add(1)
	}
	return n, err
}

func readSubIDInventory(t *testing.T, path string) subIDStockInventory {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory subIDStockInventory
	if err := json.Unmarshal(data, &inventory); err != nil {
		t.Fatal(err)
	}
	if inventory.Schema != 1 || len(inventory.Tuples) != len(protocol.SSSDProfiles()) {
		t.Fatal("incomplete stock subid matrix")
	}
	return inventory
}

func TestSSSDSubIDClientReceipt(t *testing.T) {
	inventory := readSubIDInventory(t, subIDClientReceiptPath)
	seen := make(map[string]bool)
	for _, tuple := range inventory.Tuples {
		if seen[tuple.ID] {
			t.Fatal("duplicate subid client tuple")
		}
		seen[tuple.ID] = true
		if tuple.ID == "ubuntu2204-amd64" {
			if tuple.Status != "unsupported-no-released-native-abi" || len(tuple.Binaries) != 0 || len(tuple.Packages) != 0 {
				t.Fatal("Ubuntu 22.04 must not be represented by a synthetic/foreign subid client")
			}
			continue
		}
		if tuple.Status != "signed-released-native-pair" || len(tuple.Packages) != 2 {
			t.Fatal("unverified native subid client provenance", tuple.ID)
		}
		for _, name := range []string{"plugin", "library", "header"} {
			binary := tuple.Binaries[name]
			digest, err := hex.DecodeString(binary.SHA256)
			if err != nil || len(digest) != 32 {
				t.Fatal("missing exact subid binary/header receipt", tuple.ID, name)
			}
			if name != "header" {
				want := 2
				if tuple.ID == "debian12-i386" {
					want = 1
				}
				if binary.ELFClass != want {
					t.Fatal("non-native stock subid pair", tuple.ID, name)
				}
			}
		}
		for _, proof := range tuple.Packages {
			hash, err := hex.DecodeString(proof.SHA256)
			if err != nil || len(hash) != 32 || len(proof.Signers) == 0 ||
				(proof.Method != "signed-release-index-sha256" && proof.Method != "rpm-signature-and-payload") {
				t.Fatal("missing authenticated package chain", tuple.ID)
			}
			for _, signer := range proof.Signers {
				fingerprint, err := hex.DecodeString(signer)
				if err != nil || len(fingerprint) != 20 {
					t.Fatal("unidentified package signing key", tuple.ID)
				}
			}
		}
	}
	for _, profile := range protocol.SSSDProfiles() {
		if !seen[profile.ID()] {
			t.Fatal("missing frozen subid profile", profile.ID())
		}
	}
}

func TestStockSSSDSubIDMatrix(t *testing.T) {
	if testing.Short() {
		t.Skip("external genuine subid client matrix")
	}
	path := os.Getenv("ADBIND_SSSD_SUBID_INVENTORY")
	if path == "" {
		t.Skip("requires signed restored native subid inventory")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	inventory := readSubIDInventory(t, path)
	pinned := readSubIDInventory(t, subIDClientReceiptPath)
	if !filepath.IsAbs(inventory.ResultsDirectory) {
		t.Fatal("external evidence/results directory must be absolute")
	}
	createQualificationResults(t, inventory.ResultsDirectory)
	outputRoot := openQualificationRoot(t, inventory.ResultsDirectory)
	race := os.Getenv("ADBIND_SSSD_SUBID_RACE") == "1"
	name, cgo, raceEnv := "sssd-subid.test", "0", "0"
	buildArgs := []string{"test", "-c"}
	resultsDirectory := inventory.ResultsDirectory
	if race {
		name, cgo, raceEnv = "sssd-subid-race.test", "1", "1"
		buildArgs = append(buildArgs, "-race")
		resultsDirectory = filepath.Join(resultsDirectory, "race")
	}
	binary := filepath.Join(inventory.ResultsDirectory, name)
	buildArgs = append(buildArgs, "-o", binary, ".")
	build := exec.CommandContext(t.Context(), "go", buildArgs...)
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED="+cgo)
	if output, buildErr := build.CombinedOutput(); buildErr != nil {
		t.Fatalf("build isolated subid fixture: %v: %s", buildErr, output)
	}
	buildInfo, err := buildinfo.ReadFile(binary)
	if err != nil || subIDRaceSetting(buildInfo.Settings) != race {
		t.Fatal("nested responder build does not match requested race instrumentation", err)
	}
	candidate, err := readFixtureFile(t, binary)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(candidate)
	type measuredClient struct {
		Profile, ImageID, LogFile, LogSHA256 string
		ELFClass                             int
		Passed                               bool
	}
	results := struct {
		Schema                int
		Status                string
		Race                  bool
		CandidateSHA256       string
		ExpectedNativeClients int
		UnsupportedProfiles   []string
		Clients               []measuredClient
	}{
		Schema: 1, Race: race, CandidateSHA256: hex.EncodeToString(digest[:]),
		ExpectedNativeClients: 7,
	}
	t.Cleanup(func() {
		results.Status = "failed-or-incomplete"
		if !t.Failed() && len(results.Clients) == results.ExpectedNativeClients &&
			slices.Equal(results.UnsupportedProfiles, []string{"ubuntu2204-amd64"}) {
			results.Status = "passed-genuine-client-fixture-not-live-directory"
		}
		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Error(err)
			return
		}
		name := "qualification-receipt.json"
		if race {
			name = "qualification-receipt-race.json"
		}
		if err := outputRoot.WriteFile(name, append(data, '\n'), 0o644); err != nil {
			t.Error(err)
		}
	})
	seen := make(map[string]bool)
	for _, tuple := range inventory.Tuples {
		t.Run(tuple.ID, func(t *testing.T) {
			if seen[tuple.ID] {
				t.Fatal("duplicate external stock-client tuple")
			}
			seen[tuple.ID] = true
			index := slices.IndexFunc(pinned.Tuples, func(p subIDStockTuple) bool { return p.ID == tuple.ID })
			if index < 0 {
				t.Fatal("unknown client tuple")
			}
			pin := pinned.Tuples[index]
			if tuple.ImageID != pin.ImageID || tuple.Status != pin.Status || tuple.OldAPI != pin.OldAPI {
				t.Fatal("subid client inventory differs from pinned qualification receipt")
			}
			if tuple.ID == "ubuntu2204-amd64" {
				borrow := func(context.Context, func(context.Context, *identityquery.Service) error) error {
					t.Fatal("unsupported profile borrowed a provider")
					return nil
				}
				if _, err := New(tuple.ID, borrow, netutil.Limits{}); err != nil {
					t.Fatal("baseline Ubuntu 22.04 must remain usable with subids disabled", err)
				}
				if _, err := NewWithOptions(tuple.ID, borrow, netutil.Limits{}, Options{SubIDs: true}); err == nil {
					t.Fatal("unsupported Ubuntu 22.04 subid enablement accepted")
				}
				results.UnsupportedProfiles = append(results.UnsupportedProfiles, tuple.ID)
				return
			}
			for _, name := range []string{"plugin", "library", "header"} {
				actual, expected := tuple.Binaries[name], pin.Binaries[name]
				if actual.Path != expected.Path || actual.SHA256 != expected.SHA256 || actual.ELFClass != expected.ELFClass {
					t.Fatal("unfrozen stock subid binary", name)
				}
				verifyDigest(t, actual.HostPath, expected.SHA256, expected.ELFClass)
			}
			if tuple.Binaries["header"].HostPath != filepath.Join(tuple.HeadersDirectory, "shadow", "subid.h") {
				t.Fatal("compiler header mount differs from verified release header")
			}
			if len(tuple.Packages) != len(pin.Packages) {
				t.Fatal("missing signed package evidence")
			}
			for i, proof := range tuple.Packages {
				expected := pin.Packages[i]
				if proof.SHA256 != expected.SHA256 || proof.Archive != expected.Archive || proof.Method != expected.Method ||
					!slices.Equal(proof.Signers, expected.Signers) || proof.Evidence.SHA256 != expected.Evidence.SHA256 {
					t.Fatal("package authentication receipt changed")
				}
				verifyDigest(t, proof.Evidence.HostPath, expected.Evidence.SHA256, 0)
			}
			frozen, receiptPathErr := filepath.Abs(filepath.Join("../protocol/testdata/query_profiles", tuple.ID+".json"))
			if receiptPathErr != nil {
				t.Fatal(receiptPathErr)
			}
			resultDir := tuple.ID
			if race {
				resultDir = filepath.Join("race", resultDir)
			}
			result := filepath.Join(resultsDirectory, tuple.ID)
			if mkdirErr := outputRoot.MkdirAll(resultDir, 0o755); mkdirErr != nil {
				t.Fatal(mkdirErr)
			}
			if chmodErr := outputRoot.Chmod(resultDir, 0o755); chmodErr != nil {
				t.Fatal(chmodErr)
			}
			nsswitch := filepath.Join(result, "nsswitch.conf")
			// A second files token must not become per-query error fallback.
			if writeErr := outputRoot.WriteFile(filepath.Join(resultDir, "nsswitch.conf"), []byte("passwd: files\ngroup: files\nsubid: sss files\n"), 0o644); writeErr != nil {
				t.Fatal(writeErr)
			}
			for _, name := range []string{"subuid", "subgid"} {
				if writeErr := outputRoot.WriteFile(filepath.Join(resultDir, name), nil, 0o644); writeErr != nil {
					t.Fatal(writeErr)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
			defer cancel()
			proc := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none", "--read-only")
			proc.Args = append(proc.Args,
				"--tmpfs", "/var/lib/sss:exec,mode=0755",
				"--env", "TMPDIR=/work", "--env", "ADBIND_SSSD_SUBID_CONTAINER="+tuple.ID,
				"--env", "ADBIND_SSSD_SUBID_RACE="+raceEnv,
				"--env", "GORACE=halt_on_error=1",
				"--env", "SSS_NSS_USE_MEMCACHE=NO")
			for _, bind := range []struct {
				source, target string
				writable       bool
			}{
				{source: binary, target: "/candidate"},
				{source: path, target: "/inventory.json"},
				{source: frozen, target: "/frozen.json"},
				{source: result, target: "/work", writable: true},
				{source: nsswitch, target: "/etc/nsswitch.conf"},
				{source: filepath.Join(result, "subuid"), target: "/etc/subuid"},
				{source: filepath.Join(result, "subgid"), target: "/etc/subgid"},
				{source: tuple.HeadersDirectory, target: "/headers"},
			} {
				proc.Args = append(proc.Args, "--mount", qualificationBindArgument(t, bind.source, bind.target, bind.writable))
			}
			for _, name := range []string{"plugin", "library"} {
				actual := tuple.Binaries[name]
				proc.Args = append(proc.Args, "--mount", qualificationBindArgument(t, actual.HostPath, actual.Path, false))
			}
			proc.Args = append(proc.Args, "--", tuple.ImageID, "/candidate", "-test.run", "^TestStockSSSDSubIDContainer$", "-test.v", "-test.timeout=80s")
			output, err := proc.CombinedOutput()
			t.Logf("signed native subid profile=%s image=%s responder-race=%t\n%s", tuple.ID, tuple.ImageID, race, output)
			logFile := filepath.Join(result, "qualification.log")
			if writeErr := outputRoot.WriteFile(filepath.Join(resultDir, "qualification.log"), output, 0o644); writeErr != nil {
				t.Error(writeErr)
			}
			logDigest := sha256.Sum256(output)
			results.Clients = append(results.Clients, measuredClient{
				Profile: tuple.ID, ImageID: tuple.ImageID, ELFClass: tuple.Binaries["plugin"].ELFClass,
				LogFile: logFile, LogSHA256: hex.EncodeToString(logDigest[:]), Passed: err == nil,
			})
			if err != nil {
				t.Fatalf("genuine selected subid clients rejected candidate: %v", err)
			}
		})
	}
}

func TestStockSSSDSubIDContainer(t *testing.T) {
	id := os.Getenv("ADBIND_SSSD_SUBID_CONTAINER")
	if id == "" {
		t.Skip("isolated genuine subid helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("subid helper must never bind host NSS")
	}
	if os.Getenv("SSS_NSS_USE_MEMCACHE") != "NO" {
		t.Fatal("subid helper requires stock cache bypass")
	}
	buildInfo, ok := debug.ReadBuildInfo()
	if !ok || subIDRaceSetting(buildInfo.Settings) != (os.Getenv("ADBIND_SSSD_SUBID_RACE") == "1") {
		t.Fatal("running nested responder has wrong race instrumentation")
	}
	inventory := readSubIDInventory(t, "/inventory.json")
	index := slices.IndexFunc(inventory.Tuples, func(p subIDStockTuple) bool { return p.ID == id })
	if index < 0 || id == "ubuntu2204-amd64" {
		t.Fatal("unqualified native client")
	}
	tuple := inventory.Tuples[index]
	data, err := os.ReadFile("/frozen.json")
	if err != nil {
		t.Fatal(err)
	}
	var frozen struct {
		Packages []struct{ File, SHA256 string } `json:"package_archives"`
	}
	if decodeErr := json.Unmarshal(data, &frozen); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if !slices.ContainsFunc(frozen.Packages, func(p struct{ File, SHA256 string }) bool {
		return p.File == tuple.Packages[0].Archive && p.SHA256 == tuple.Packages[0].SHA256
	}) {
		t.Fatal("subid plugin archive not in original frozen package receipts")
	}
	for _, name := range []string{"plugin", "library", "header"} {
		actual := tuple.Binaries[name]
		verifyDigest(t, actual.Path, actual.SHA256, actual.ELFClass)
	}
	prepareStockClientDirectories(t, false)
	if writeErr := os.WriteFile("/work/subid-client.c", []byte(stockSubIDClient), 0o600); writeErr != nil {
		t.Fatal(writeErr)
	}
	args := []string{"-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd", "-I/headers", "/work/subid-client.c", "-ldl", "-o", "/work/subid-client"}
	if tuple.Binaries["plugin"].ELFClass == 1 {
		args = append([]string{"-m32"}, args...)
	}
	if tuple.OldAPI {
		args = append([]string{"-DSTOCK_SUBID_OLD_API"}, args...)
	}
	compile := exec.CommandContext(t.Context(), "/usr/bin/gcc", args...)
	compile.Env = append(os.Environ(), "TMPDIR=/work")
	if output, compileErr := compile.CombinedOutput(); compileErr != nil {
		t.Fatalf("compile released-header subid caller: %v: %s", compileErr, output)
	}
	executable, err := os.ReadFile("/work/subid-client")
	if err != nil || len(executable) < 5 || int(executable[4]) != tuple.Binaries["plugin"].ELFClass {
		t.Fatal("stock subid caller has wrong architecture", err)
	}

	unused, backend := querytest.New(t)
	unused.Retire()
	var failure atomic.Pointer[fixtureFailure]
	var empty, invalid atomic.Bool
	var borrows, providers, rootPeers, userPeers, canceled atomic.Int64
	service, err := identityquery.New([]identityquery.Scope{{
		DNSName: "example.test", Aliases: []string{"EXAMPLE"}, Primary: true,
		Checkpoint: func(ctx context.Context) (func(context.Context) error, error) {
			return func(ctx context.Context) error { return ctx.Err() }, ctx.Err()
		},
		DatabaseCheckpoint: func(ctx context.Context) (func(context.Context) error, error) {
			return func(ctx context.Context) error { return ctx.Err() }, ctx.Err()
		},
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := *backend
			view.Context = ctx
			return &view, func() error { return ctx.Err() }
		},
		SubIDs: func(ctx context.Context) ([]subidranges.Record, error) {
			providers.Add(1)
			if failed := failure.Load(); failed != nil {
				if failed.timeout {
					<-ctx.Done()
					canceled.Add(1)
					return nil, ctx.Err()
				}
				return nil, failed.err
			}
			if empty.Load() {
				return []subidranges.Record{}, nil
			}
			record := subidranges.Record{
				OwnerDN: "CN=alice,DC=example,DC=test",
				UID:     subidranges.Range{Start: 2147487744, Count: 65536},
				GID:     subidranges.Range{Start: 3221233664, Count: 32768},
			}
			if invalid.Load() {
				record.GID.Count = 0
			}
			return []subidranges.Record{record}, ctx.Err()
		},
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer service.Retire()
	borrow := func(ctx context.Context, read func(context.Context, *identityquery.Service) error) error {
		borrows.Add(1)
		peer, ok := server.QueryPeerFromContext(ctx)
		if !ok || peer.PID <= 0 {
			t.Error("subid request lost kernel peer")
		}
		switch peer.UID {
		case 0:
			rootPeers.Add(1)
		case 65534:
			userPeers.Add(1)
		}
		return read(ctx, service)
	}
	limits := netutil.Limits{RequestTimeout: 100 * time.Millisecond}
	responder, err := NewWithOptions(id, borrow, limits, Options{SubIDs: true})
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Responder]
	current.Store(responder)
	var wire subIDWireCounts
	endpoints, err := server.PrepareQueryEndpoints(nil, []server.QueryEndpoint{{
		Name: "sss-subid", Kind: "sssd-nss", Profile: id, Path: "/var/lib/sss/pipes/nss", Mode: 0o666,
		Adapter: server.QueryAdapter{ConnectionBytes: responder.ConnectionReservation(), Serve: func(ctx context.Context, conn net.Conn) error {
			return current.Load().Serve(ctx, &subIDObservedConn{Conn: conn, t: t, counts: &wire})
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
		if serveErr := <-done; serveErr != nil {
			t.Error(serveErr)
		}
	}()
	plugin, library := "/usr/lib64/libsubid_sss.so", "/usr/lib64/libsubid.so.3"
	switch [2]string{tuple.Binaries["plugin"].Path, tuple.Binaries["library"].Path} {
	case [2]string{"/usr/lib64/libsubid_sss.so", "/usr/lib64/libsubid.so.3"}:
	case [2]string{"/usr/lib64/libsubid_sss.so", "/usr/lib64/libsubid.so.5"}:
		library = "/usr/lib64/libsubid.so.5"
	case [2]string{"/usr/lib/i386-linux-gnu/libsubid_sss.so", "/usr/lib/i386-linux-gnu/libsubid.so.4"}:
		plugin, library = "/usr/lib/i386-linux-gnu/libsubid_sss.so", "/usr/lib/i386-linux-gnu/libsubid.so.4"
	case [2]string{"/usr/lib/x86_64-linux-gnu/libsubid_sss.so", "/usr/lib/x86_64-linux-gnu/libsubid.so.4"}:
		plugin, library = "/usr/lib/x86_64-linux-gnu/libsubid_sss.so", "/usr/lib/x86_64-linux-gnu/libsubid.so.4"
	case [2]string{"/usr/lib/x86_64-linux-gnu/libsubid_sss.so", "/usr/lib/x86_64-linux-gnu/libsubid.so.5"}:
		plugin, library = "/usr/lib/x86_64-linux-gnu/libsubid_sss.so", "/usr/lib/x86_64-linux-gnu/libsubid.so.5"
	default:
		t.Fatal("unsupported verified stock subid plugin/library pair")
	}
	run := func(t *testing.T, uid uint32, mode string, status int) {
		t.Helper()
		var proc *exec.Cmd
		switch {
		case mode == "positive" && status == 0:
			proc = exec.CommandContext(ctx, "/work/subid-client", plugin, library, "positive", "0")
		case mode == "absence" && status == 1:
			proc = exec.CommandContext(ctx, "/work/subid-client", plugin, library, "absence", "1")
		case mode == "failure" && status == 2:
			proc = exec.CommandContext(ctx, "/work/subid-client", plugin, library, "failure", "2")
		case mode == "failure" && status == 3:
			proc = exec.CommandContext(ctx, "/work/subid-client", plugin, library, "failure", "3")
		case mode == "invalid-pair" && status == 2:
			proc = exec.CommandContext(ctx, "/work/subid-client", plugin, library, "invalid-pair", "2")
		case mode == "disabled" && status == 2:
			proc = exec.CommandContext(ctx, "/work/subid-client", plugin, library, "disabled", "2")
		default:
			t.Fatalf("unsupported stock subid mode %s with status %d", mode, status)
		}
		proc.Env = append(os.Environ(), "SSS_NSS_USE_MEMCACHE=NO",
			"LD_LIBRARY_PATH="+filepath.Dir(tuple.Binaries["plugin"].Path))
		if uid != 0 {
			proc.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
		}
		output, commandErr := proc.CombinedOutput()
		t.Logf("genuine subid uid=%d mode=%s: %s", uid, mode, output)
		if commandErr != nil {
			t.Fatalf("stock subid oracle: %v", commandErr)
		}
	}
	for _, uid := range []uint32{0, 65534} {
		run(t, uid, "positive", 0)
	}
	t.Run("concurrent-processes", func(t *testing.T) {
		for _, uid := range []uint32{0, 65534, 65534} {
			t.Run(fmt.Sprint(uid), func(t *testing.T) {
				t.Parallel()
				run(t, uid, "positive", 0)
			})
		}
	})
	empty.Store(true)
	run(t, 0, "absence", 1)
	empty.Store(false)
	for _, test := range []struct {
		name   string
		fail   fixtureFailure
		status int
	}{
		{"backend", fixtureFailure{err: errors.New("subid backend outage")}, 2},
		{"denied", fixtureFailure{err: queryError(identityquery.Denied, "subid denied")}, 2},
		{"busy", fixtureFailure{err: queryError(identityquery.Busy, "subid busy")}, 3},
		{"limit", fixtureFailure{err: queryError(identityquery.TooLarge, "subid census limit")}, 2},
		{"corrupt", fixtureFailure{err: persist.ErrCorrupt}, 2},
		{"canceled", fixtureFailure{timeout: true}, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			failure.Store(&test.fail)
			for _, uid := range []uint32{0, 65534} {
				run(t, uid, "failure", test.status)
			}
		})
	}
	failure.Store(nil)
	if canceled.Load() == 0 {
		t.Fatal("subid provider never observed request cancellation")
	}
	invalid.Store(true)
	run(t, 0, "invalid-pair", 2)
	invalid.Store(false)
	if providers.Load() == 0 || rootPeers.Load() == 0 || userPeers.Load() == 0 {
		t.Fatal("subid providers and both root/unprivileged peers must be observed")
	}
	disabled, err := New(id, borrow, limits)
	if err != nil {
		t.Fatal(err)
	}
	current.Store(disabled)
	before := borrows.Load()
	run(t, 0, "disabled", 2)
	if borrows.Load() != before {
		t.Fatal("default-disabled subids borrowed provider")
	}
	current.Store(responder)
	run(t, 65534, "positive", 0)
	if wire.positive.Load() == 0 || wire.absent.Load() == 0 || wire.failed.Load() == 0 {
		t.Fatal("genuine clients did not observe all original positive/absence/error wire shapes")
	}
	t.Logf("original subid frames: positive=%d absent=%d error=%d",
		wire.positive.Load(), wire.absent.Load(), wire.failed.Load())
}

// Source receipts deliberately contain digests, not mirrored upstream sources.
func TestSSSDSubIDSourceReceipt(t *testing.T) {
	const root = "../protocol/testdata/query_profiles/"
	data, err := os.ReadFile(root + "sssd_subid_sources.json")
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		Schema  int
		Sources []struct {
			Commit, Version string
			Profiles        []string
			Files           []struct{ Path, SHA256 string }
		}
		Headers []struct {
			Commit, SHA256 string
			Profiles       []string
		} `json:"shadow_headers"`
		SchemaSource struct{ Commit, SHA256 string } `json:"schema_source"`
		OIDs         map[string]string               `json:"schema_oids"`
	}
	if decodeErr := json.Unmarshal(data, &receipt); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	data, err = os.ReadFile(root + "catalog.json")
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
	if catalogErr := json.Unmarshal(data, &catalog); catalogErr != nil {
		t.Fatal(catalogErr)
	}
	seen, commits := make(map[string]bool), make(map[string]bool)
	for _, source := range receipt.Sources {
		commit, err := hex.DecodeString(source.Commit)
		if err != nil || len(commit) != 20 || commits[source.Commit] {
			t.Fatal("invalid or duplicate subid source commit")
		}
		commits[source.Commit] = true
		hashes := make(map[string]string)
		for _, file := range source.Files {
			digest, err := hex.DecodeString(file.SHA256)
			if err != nil || len(digest) != 32 || hashes[file.Path] != "" {
				t.Fatal("invalid subid source digest")
			}
			hashes[file.Path] = file.SHA256
		}
		for _, path := range []string{"src/sss_client/subid/sss_subid.c", "src/sss_client/sss_cli.h", "src/sss_client/common.c", "src/responder/nss/nss_protocol_subid.c"} {
			if hashes[path] == "" {
				t.Fatal("missing subid client/transport/encoder source receipt", path)
			}
		}
		for _, id := range source.Profiles {
			matched := false
			for _, profile := range catalog.Profiles {
				if profile.ID == id {
					matched = profile.Source.Commit == source.Commit && profile.Source.Version == source.Version &&
						profile.Source.HeaderSHA256 == hashes["src/sss_client/sss_cli.h"]
				}
			}
			if seen[id] || !matched {
				t.Fatal("subid source differs from frozen catalog", id)
			}
			seen[id] = true
		}
	}
	if receipt.Schema != 1 || len(commits) != 7 || len(seen) != len(protocol.SSSDProfiles()) {
		t.Fatal("incomplete subid source receipt")
	}
	seenHeaders := make(map[string]bool)
	for _, header := range receipt.Headers {
		commit, err := hex.DecodeString(header.Commit)
		digest, hashErr := hex.DecodeString(header.SHA256)
		if err != nil || hashErr != nil || len(commit) != 20 || len(digest) != 32 {
			t.Fatal("invalid release-header source receipt")
		}
		for _, id := range header.Profiles {
			if !seen[id] || id == "ubuntu2204-amd64" || seenHeaders[id] {
				t.Fatal("unqualified or duplicate subid header", id)
			}
			seenHeaders[id] = true
		}
	}
	if len(seenHeaders) != 7 || receipt.SchemaSource.Commit != "c7da7e0dc979c2ecd834a0727114f53cdf878297" ||
		receipt.SchemaSource.SHA256 != "1179ebf8c5bef5a46ef2d8728a4c3beb820761772ed7ebb33e9c3eab032b7981" {
		t.Fatal("missing independently pinned public ABI/schema evidence")
	}
	for name, oid := range map[string]string{
		"ipaSubordinateId": "2.16.840.1.113730.3.8.24.4", "ipaSubordinateIdEntry": "2.16.840.1.113730.3.8.24.5",
		"ipaSubUidNumber": "2.16.840.1.113730.3.8.23.7", "ipaSubUidCount": "2.16.840.1.113730.3.8.23.8",
		"ipaSubGidNumber": "2.16.840.1.113730.3.8.23.10", "ipaSubGidCount": "2.16.840.1.113730.3.8.23.11",
		"ipaOwner": "2.16.840.1.113730.3.8.23.13",
	} {
		if receipt.OIDs[name] != oid {
			t.Fatal("subid schema OID receipt changed", name)
		}
	}
}
