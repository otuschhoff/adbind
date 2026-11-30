//go:build linux

package winbindquery

import (
	"context"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/protocol"
	"github.com/otuschhoff/adbind/pkg/server"
	"github.com/otuschhoff/adbind/pkg/wins"
)

const (
	winsClientReceipt = "../protocol/testdata/query_profiles/winbind_wins_clients.json"
	winsSourceReceipt = "../protocol/testdata/query_profiles/winbind_wins_sources.json"
)

type winsClientTuple struct {
	ID              string
	ImageID         string `json:"image_id"`
	BaselineImageID string `json:"baseline_image_id"`
	Library         clientBinary
	Header          clientBinary
	WBInfo          clientBinary `json:"wbinfo"`
}

type winsClientInventory struct {
	Schema           int
	ResultsDirectory string `json:"results_directory"`
	Tuples           []winsClientTuple
}

func readWINSClients(t *testing.T, path string) winsClientInventory {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	var receipt winsClientInventory
	if err := json.Unmarshal(data, &receipt); err != nil {
		t.Fatal(err)
	}
	if receipt.Schema != 1 || len(receipt.Tuples) != len(protocol.NativeWinbindProfiles()) {
		t.Fatal("original WINS clients must cover eight exact frozen profiles")
	}
	return receipt
}

func winsDigest(t *testing.T, path, digest string, elf int) {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != digest {
		t.Fatalf("original artifact digest mismatch: %s", path)
	}
	if elf != 0 && (len(data) < 5 || string(data[:4]) != "\x7fELF" || int(data[4]) != elf) {
		t.Fatalf("incorrect original ELF ABI: %s", path)
	}
}

func winsRace(settings []debug.BuildSetting) bool {
	for _, setting := range settings {
		if setting.Key == "-race" {
			return setting.Value == "true"
		}
	}
	return false
}

func TestWINSOriginalClientReceipts(t *testing.T) {
	clients := readWINSClients(t, winsClientReceipt)
	seen := map[string]bool{}
	for _, tuple := range clients.Tuples {
		if seen[tuple.ID] {
			t.Fatal("duplicate WINS original client", tuple.ID)
		}
		seen[tuple.ID] = true
		for _, digest := range []string{
			tuple.Library.SHA256, tuple.Header.SHA256, tuple.WBInfo.SHA256,
			strings.TrimPrefix(tuple.ImageID, "sha256:"), strings.TrimPrefix(tuple.BaselineImageID, "sha256:"),
		} {
			b, err := hex.DecodeString(digest)
			if err != nil || len(b) != 32 {
				t.Fatal("unpinned original WINS artifact", tuple.ID)
			}
		}
		want := 2
		if tuple.ID == "debian12-i386" {
			want = 1
		}
		if tuple.Library.ELFClass != want || tuple.WBInfo.ELFClass != 2 || tuple.Header.ELFClass != 0 {
			t.Fatal("native API ABI must not be inferred from stock wbinfo", tuple.ID)
		}
		data, err := os.ReadFile(filepath.Join("../protocol/testdata/query_profiles", tuple.ID+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var frozen struct {
			ImageID  string                  `json:"image_id"`
			Binaries map[string]clientBinary `json:"binaries"`
		}
		if err := json.Unmarshal(data, &frozen); err != nil {
			t.Fatal(err)
		}
		if tuple.BaselineImageID != frozen.ImageID || !reflect.DeepEqual(tuple.WBInfo, frozen.Binaries["wbinfo"]) {
			t.Fatal("original WINS baseline/wbinfo differs from frozen profile", tuple.ID)
		}
	}
	for _, profile := range protocol.NativeWinbindProfiles() {
		if !seen[profile.ID()] {
			t.Fatal("missing original WINS client", profile.ID())
		}
	}
	data, err := os.ReadFile(winsSourceReceipt)
	if err != nil {
		t.Fatal(err)
	}
	var sources struct {
		Schema  int
		Sources []struct {
			Version, Commit string
			Profiles        []string
			Files           []struct{ Path, SHA256 string }
		}
		Profiles []struct {
			ID              string
			Interface       int
			ByIP            int `json:"by_ip"`
			ByName          int `json:"by_name"`
			RequestCapacity int `json:"request_capacity"`
			ResponseOffset  int `json:"response_winsresp"`
			ResponseCap     int `json:"response_capacity"`
		}
	}
	if decodeErr := json.Unmarshal(data, &sources); decodeErr != nil {
		t.Fatal(decodeErr)
	}
	var catalog struct {
		Profiles []struct {
			ID     string
			Source struct {
				Version, Commit string
				HeaderSHA256    string `json:"header_sha256"`
			} `json:"winbind_source"`
		}
	}
	data, err = os.ReadFile("../protocol/testdata/query_profiles/catalog.json")
	if err != nil || json.Unmarshal(data, &catalog) != nil {
		t.Fatal("cannot read frozen source catalog", err)
	}
	if sources.Schema != 1 || len(sources.Profiles) != len(clients.Tuples) {
		t.Fatal("incomplete WINS source/ABI receipt")
	}
	covered := map[string]bool{}
	for _, source := range sources.Sources {
		commit, err := hex.DecodeString(source.Commit)
		if err != nil || len(commit) != 20 {
			t.Fatal("unpinned original Samba commit")
		}
		files := map[string]string{}
		for _, file := range source.Files {
			digest, err := hex.DecodeString(file.SHA256)
			if err != nil || len(digest) != 32 || files[file.Path] != "" {
				t.Fatal("invalid WINS original file digest")
			}
			files[file.Path] = file.SHA256
		}
		for _, file := range []string{
			"nsswitch/winbind_struct_protocol.h", "nsswitch/libwbclient/wbclient.h",
			"nsswitch/libwbclient/wbc_util.c", "nsswitch/libwbclient/wbclient.c", "nsswitch/wb_common.c",
			"nsswitch/wbinfo.c", "source3/winbindd/winbindd_wins_byname.c",
			"source3/winbindd/winbindd_wins_byip.c", "source3/libsmb/namequery.c", "source3/libsmb/nmblib.c",
		} {
			if files[file] == "" {
				t.Fatal("missing original WINS source", file)
			}
		}
		for _, id := range source.Profiles {
			if covered[id] {
				t.Fatal("duplicate original WINS source profile", id)
			}
			matched := false
			for _, profile := range catalog.Profiles {
				if profile.ID == id {
					matched = source.Commit == profile.Source.Commit && source.Version == profile.Source.Version &&
						files["nsswitch/winbind_struct_protocol.h"] == profile.Source.HeaderSHA256
				}
			}
			if !matched {
				t.Fatal("WINS source differs from frozen catalog", id)
			}
			for _, tuple := range clients.Tuples {
				if tuple.ID == id && tuple.Header.SHA256 != files["nsswitch/libwbclient/wbclient.h"] {
					t.Fatal("original public client header differs from pinned source", id)
				}
			}
			covered[id] = true
		}
	}
	for _, profile := range sources.Profiles {
		ip, name := 40, 41
		if profile.Interface == 33 {
			ip, name = 39, 40
		}
		if !covered[profile.ID] || profile.ByIP != ip || profile.ByName != name ||
			profile.RequestCapacity != 256 || profile.ResponseOffset != 8 || profile.ResponseCap != 256 {
			t.Fatal("incorrect original WINS command/field receipt", profile.ID)
		}
	}
}

func TestStockWINSClientMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_WINS_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("requires immutable isolated original WINS clients")
	}
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	inventory, pins := readWINSClients(t, path), readWINSClients(t, winsClientReceipt)
	if !reflect.DeepEqual(inventory.Tuples, pins.Tuples) || !filepath.IsAbs(inventory.ResultsDirectory) {
		t.Fatal("original WINS inventory differs from committed immutable receipts")
	}
	race := os.Getenv("ADBIND_WINS_CLIENT_RACE") == "1"
	results, cgo := inventory.ResultsDirectory, "0"
	args := []string{"test", "-c"}
	if race {
		results, cgo = filepath.Join(results, "race"), "1"
		args = append(args, "-race")
	}
	container, err := os.OpenRoot("/")
	if err != nil {
		t.Fatal(err)
	}
	resultPath := strings.TrimPrefix(filepath.Clean(results), "/")
	if mkdirErr := container.MkdirAll(resultPath, 0o755); mkdirErr != nil {
		t.Fatal(errors.Join(mkdirErr, container.Close()))
	}
	outputRoot, openErr := container.OpenRoot(resultPath)
	if rootErr := errors.Join(openErr, container.Close()); rootErr != nil {
		if outputRoot != nil {
			rootErr = errors.Join(rootErr, outputRoot.Close())
		}
		t.Fatal(rootErr)
	}
	t.Cleanup(func() {
		if closeErr := outputRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	work := filepath.Join(results, "work")
	if mkdirErr := outputRoot.MkdirAll("work", 0o755); mkdirErr != nil {
		t.Fatal(mkdirErr)
	}
	binary := filepath.Join(results, "wins-client.test")
	args = append(args, "-o", binary, ".")
	command := exec.CommandContext(t.Context(), "go", args...)
	command.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED="+cgo,
		"GOTMPDIR="+work, "TMPDIR="+work)
	if output, buildErr := command.CombinedOutput(); buildErr != nil {
		t.Fatalf("build original WINS nested fixture: %v: %s", buildErr, output)
	}
	info, err := buildinfo.ReadFile(binary)
	if err != nil || winsRace(info.Settings) != race {
		t.Fatal("nested WINS responder race setting mismatch", err)
	}
	candidate, err := outputRoot.ReadFile("wins-client.test")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(candidate)
	type outcome struct {
		ID, ImageID, LogSHA256 string
		ELFClass               int
		Passed                 bool
	}
	receipt := struct {
		Schema          int
		Race            bool
		CandidateSHA256 string
		Clients         []outcome
	}{Schema: 1, Race: race, CandidateSHA256: hex.EncodeToString(sum[:])}
	for _, tuple := range inventory.Tuples {
		t.Run(tuple.ID, func(t *testing.T) {
			winsDigest(t, tuple.Header.HostPath, tuple.Header.SHA256, 0)
			ctx, cancel := context.WithTimeout(t.Context(), 120*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none")
			cmd.Args = append(cmd.Args,
				"--env", "ADBIND_WINS_CLIENT_CONTAINER="+tuple.ID,
				"--env", fmt.Sprintf("ADBIND_WINS_CLIENT_RACE=%t", race))
			cmd.Args = appendStockBindMounts(t, cmd.Args,
				stockBindMount{source: binary, target: "/candidate"},
				stockBindMount{source: path, target: "/wins-inventory.json"},
				stockBindMount{source: filepath.Dir(tuple.Header.HostPath), target: "/headers"})
			cmd.Args = append(cmd.Args, "--",
				tuple.ImageID, "/candidate", "-test.run", "^TestStockWINSClientContainer$", "-test.v", "-test.timeout=100s")
			output, commandErr := cmd.CombinedOutput()
			t.Logf("original WINS profile=%s library-ELF=%d nested-race=%t\n%s",
				tuple.ID, tuple.Library.ELFClass, race, output)
			if writeErr := outputRoot.WriteFile(tuple.ID+".log", output, 0o644); writeErr != nil {
				t.Fatal(writeErr)
			}
			digest := sha256.Sum256(output)
			receipt.Clients = append(receipt.Clients, outcome{
				tuple.ID, tuple.ImageID,
				hex.EncodeToString(digest[:]), tuple.Library.ELFClass, commandErr == nil,
			})
			if commandErr != nil {
				t.Errorf("original WINS client failed: %v", commandErr)
			}
		})
	}
	data, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if writeErr := outputRoot.WriteFile("receipt.json", append(data, '\n'), 0o644); writeErr != nil {
		t.Fatal(writeErr)
	}
}

type winsOriginalFixture struct{ calls atomic.Int64 }

func (f *winsOriginalFixture) LookupName(_ context.Context, name string) ([]netip.Addr, error) {
	f.calls.Add(1)
	names := []string{"invalid", "malformed", "missing", "denied", "toolarge", "unavailable"}
	errs := []error{wins.ErrInvalid, wins.ErrMalformed, wins.ErrNotFound, wins.ErrDenied, wins.ErrTooLarge, wins.ErrUnavailable}
	for i, key := range names {
		if strings.EqualFold(name, key) {
			return nil, errs[i]
		}
	}
	if strings.EqualFold(name, "empty") {
		return nil, nil
	}
	if strings.EqualFold(name, "unknown") {
		return nil, errors.New("unclassified configured provider failure")
	}
	if strings.EqualFold(name, "overflow") {
		addresses := make([]netip.Addr, 16)
		for i := range addresses {
			addresses[i] = netip.AddrFrom4([4]byte{203, 123, 123, byte(100 + i)})
		}
		return addresses, nil
	}
	if strings.EqualFold(name, "BoundaryName14") {
		addresses := make([]netip.Addr, 15)
		for i := range addresses {
			addresses[i] = netip.AddrFrom4([4]byte{203, 123, 123, byte(100 + i)})
		}
		return addresses, nil
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.7"), netip.MustParseAddr("192.0.2.8")}, nil
}

func (f *winsOriginalFixture) LookupAddress(_ context.Context, address netip.Addr) ([]string, error) {
	f.calls.Add(1)
	if !address.Is4() {
		return nil, wins.ErrInvalid
	}
	if address == netip.MustParseAddr("192.0.2.2") {
		return []string{}, nil
	}
	if address == netip.MustParseAddr("192.0.2.20") {
		return strings.Fields(strings.Repeat("FifteenByteNameX ", 30)), nil
	}
	if address == netip.MustParseAddr("192.0.2.30") {
		return strings.Fields(strings.Repeat(strings.Repeat("A", 15)+" ", 4) +
			strings.Repeat(strings.Repeat("b", 14)+" ", 12)), nil
	}
	if address == netip.MustParseAddr("192.0.2.16") {
		return nil, errors.New("unclassified configured provider failure")
	}
	n := address.As4()[3]
	if n >= 10 && n < 16 {
		return nil, []error{
			wins.ErrInvalid, wins.ErrMalformed, wins.ErrNotFound,
			wins.ErrDenied, wins.ErrTooLarge, wins.ErrUnavailable,
		}[n-10]
	}
	return []string{"Server", "Alias", "Server"}, nil
}

func TestStockWINSClientContainer(t *testing.T) {
	id := os.Getenv("ADBIND_WINS_CLIENT_CONTAINER")
	if id == "" {
		t.Skip("isolated original WINS client helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("must never create host winbind sockets", err)
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || winsRace(info.Settings) != (os.Getenv("ADBIND_WINS_CLIENT_RACE") == "true") {
		t.Fatal("running original WINS nested responder lacks requested instrumentation")
	}
	inventory := readWINSClients(t, "/wins-inventory.json")
	var tuple winsClientTuple
	for _, item := range inventory.Tuples {
		if item.ID == id {
			tuple = item
		}
	}
	if tuple.ID == "" {
		t.Fatal("unqualified original WINS client")
	}
	winsDigest(t, tuple.Library.Path, tuple.Library.SHA256, tuple.Library.ELFClass)
	winsDigest(t, tuple.WBInfo.Path, tuple.WBInfo.SHA256, tuple.WBInfo.ELFClass)
	winsDigest(t, "/headers/wbclient.h", tuple.Header.SHA256, 0)
	if err := os.MkdirAll("/work", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("/work/wins-client.c", []byte(stockWINSClient), 0o600); err != nil {
		t.Fatal(err)
	}
	compileArgs := []string{
		"-pipe", "-std=c11", "-Wall", "-Wextra", "-Werror", "-fuse-ld=bfd",
		"-I/headers", "/work/wins-client.c", "-ldl", "-o", "/work/wins-client",
	}
	if tuple.Library.ELFClass == 1 {
		compileArgs = append([]string{"-m32"}, compileArgs...)
	}
	compile := exec.CommandContext(t.Context(), "/usr/bin/gcc", compileArgs...)
	compile.Env = append(os.Environ(), "TMPDIR=/work")
	if output, err := compile.CombinedOutput(); err != nil {
		t.Fatalf("compile original WINS public header caller: %v: %s", err, output)
	}
	program, err := os.ReadFile("/work/wins-client")
	if err != nil || len(program) < 5 || int(program[4]) != tuple.Library.ELFClass {
		t.Fatal("original WINS caller has wrong ELF ABI", err)
	}
	var borrowed atomic.Int64
	borrow := identityquery.Borrow(func(context.Context, func(context.Context, *identityquery.Service) error) error {
		borrowed.Add(1)
		return errors.New("AD identity backend deliberately unavailable")
	})
	provider := &winsOriginalFixture{}
	enabled, err := NewWithOptions(id, borrow, netutil.Limits{}, Options{WINS: provider})
	if err != nil {
		t.Fatal(err)
	}
	disabled, err := NewWithOptions(id, borrow, netutil.Limits{}, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var current atomic.Pointer[Responder]
	current.Store(enabled)
	path := prepareNativeWinbindSocket(t)
	endpoints, err := server.PrepareQueryEndpoints(nil, []server.QueryEndpoint{{
		Name: "original-wins", Kind: "winbind", Profile: id, Path: path, Mode: 0o666,
		Adapter: server.QueryAdapter{
			ConnectionBytes: enabled.ConnectionReservation(),
			Serve:           func(ctx context.Context, conn net.Conn) error { return current.Load().Serve(ctx, conn) },
		},
	}}, netutil.Limits{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- endpoints.Run(ctx) }()
	stopped := false
	stop := func() {
		if !stopped {
			cancel()
			if doneErr := <-done; doneErr != nil {
				t.Error(doneErr)
			}
			stopped = true
		}
	}
	defer stop()
	library := "/usr/lib64/libwbclient.so.0"
	switch tuple.Library.Path {
	case "/usr/lib64/libwbclient.so.0":
	case "/usr/lib/i386-linux-gnu/libwbclient.so.0":
		library = "/usr/lib/i386-linux-gnu/libwbclient.so.0"
	case "/usr/lib/x86_64-linux-gnu/libwbclient.so.0":
		library = "/usr/lib/x86_64-linux-gnu/libwbclient.so.0"
	default:
		t.Fatalf("unsupported verified stock WINS library %q", tuple.Library.Path)
	}
	run := func(command *exec.Cmd) error {
		output, commandErr := command.CombinedOutput()
		t.Logf("original WINS API name=%q ip=%q: %s", command.Args[2], command.Args[3], output)
		if commandErr != nil {
			return fmt.Errorf("original WINS API: %w: %s", commandErr, output)
		}
		return nil
	}
	const (
		successName      = "192.0.2.7 192.0.2.8\tMiXeD\n"
		successIP        = "192.0.2.1\tServer Alias Server\n"
		boundaryNameText = "203.123.123.100 203.123.123.101 203.123.123.102 203.123.123.103 203.123.123.104 " +
			"203.123.123.105 203.123.123.106 203.123.123.107 203.123.123.108 203.123.123.109 " +
			"203.123.123.110 203.123.123.111 203.123.123.112 203.123.123.113 203.123.123.114\tBoundaryName14\n"
		boundaryIPText = "192.0.2.30\t" +
			"AAAAAAAAAAAAAAA AAAAAAAAAAAAAAA AAAAAAAAAAAAAAA AAAAAAAAAAAAAAA " +
			"bbbbbbbbbbbbbb bbbbbbbbbbbbbb bbbbbbbbbbbbbb bbbbbbbbbbbbbb " +
			"bbbbbbbbbbbbbb bbbbbbbbbbbbbb bbbbbbbbbbbbbb bbbbbbbbbbbbbb " +
			"bbbbbbbbbbbbbb bbbbbbbbbbbbbb bbbbbbbbbbbbbb bbbbbbbbbbbbbb\n"
	)
	boundaryAddresses, err := provider.LookupName(t.Context(), "BoundaryName14")
	if err != nil {
		t.Fatal(err)
	}
	addressText := make([]string, len(boundaryAddresses))
	for index, address := range boundaryAddresses {
		addressText[index] = address.String()
	}
	boundaryNames, err := provider.LookupAddress(t.Context(), netip.MustParseAddr("192.0.2.30"))
	if err != nil {
		t.Fatal(err)
	}
	boundaryName := strings.Join(addressText, " ") + "\tBoundaryName14\n"
	boundaryIP := "192.0.2.30\t" + strings.Join(boundaryNames, " ") + "\n"
	if len(boundaryName) != 255 || len(boundaryIP) != 255 {
		t.Fatal("original text boundary fixture must be exactly 255 bytes")
	}
	if boundaryName != boundaryNameText || boundaryIP != boundaryIPText {
		t.Fatal("provider no longer supplies the exact stock WINS boundary fixtures")
	}
	success := func() *exec.Cmd {
		return exec.CommandContext(ctx, "/work/wins-client", library, "MiXeD", "192.0.2.1", "0", "0", successName, successIP, "1")
	}
	for _, command := range []*exec.Cmd{
		success(),
		exec.CommandContext(ctx, "/work/wins-client", library, "MiXeD", "192.0.2.2", "0", "0", successName, "192.0.2.2\n", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "BoundaryName14", "192.0.2.30", "0", "0", boundaryNameText, boundaryIPText, "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "empty", "192.0.2.1", "7", "0", "", successIP, "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "unknown", "192.0.2.16", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "overflow", "192.0.2.20", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "XXXXXXXXXXXXXXXX", "::1", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "bad\tname", "not-an-address", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "invalid", "192.0.2.10", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "malformed", "192.0.2.11", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "missing", "192.0.2.12", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "denied", "192.0.2.13", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "toolarge", "192.0.2.14", "7", "7", "", "", "1"),
		exec.CommandContext(ctx, "/work/wins-client", library, "unavailable", "192.0.2.15", "7", "7", "", "", "1"),
	} {
		if err := run(command); err != nil {
			t.Fatal(err)
		}
	}
	if tuple.WBInfo.Path != "/usr/bin/wbinfo" {
		t.Fatal("WINS oracle requires the pinned /usr/bin/wbinfo")
	}
	for _, cli := range []struct {
		command *exec.Cmd
		text    string
	}{
		{exec.CommandContext(t.Context(), "/usr/bin/wbinfo", "--WINS-by-name", "MiXeD"), successName + "\n"},
		{exec.CommandContext(t.Context(), "/usr/bin/wbinfo", "--WINS-by-ip", "192.0.2.1"), successIP + "\n"},
		{exec.CommandContext(t.Context(), "/usr/bin/wbinfo", "--WINS-by-ip", "192.0.2.2"), "192.0.2.2\n\n"},
	} {
		output, err := cli.command.CombinedOutput()
		if err != nil || string(output) != cli.text {
			t.Fatalf("original wbinfo exact double-LF output: %v got=%q want=%q", err, output, cli.text)
		}
	}
	var workers sync.WaitGroup
	for range 4 {
		workers.Go(func() {
			if err := run(success()); err != nil {
				t.Error(err)
			}
		})
	}
	workers.Wait()
	beforeInvalid := provider.calls.Load()
	if err := run(exec.CommandContext(ctx, "/work/wins-client", library, "bad\tname", "::1", "7", "7", "", "", "0")); err != nil {
		t.Fatal(err)
	}
	if provider.calls.Load() != beforeInvalid {
		t.Fatal("invalid native name/address reached the configured provider")
	}
	before := provider.calls.Load()
	current.Store(disabled)
	if err := run(exec.CommandContext(ctx, "/work/wins-client", library, "MiXeD", "192.0.2.1", "7", "7", "", "", "0")); err != nil {
		t.Fatal(err)
	}
	if provider.calls.Load() != before {
		t.Fatal("default-disabled WINS called the previously configured provider")
	}
	current.Store(enabled)
	if err := run(success()); err != nil {
		t.Fatal(err)
	}
	if borrowed.Load() != 0 {
		t.Fatal("original WINS queries depended on unavailable AD identity backend")
	}
	stop()
	if err := run(exec.CommandContext(ctx, "/work/wins-client", library, "MiXeD", "192.0.2.1", "6", "6", "", "", "0")); err != nil {
		t.Fatal(err)
	}
	t.Logf("ORIGINAL_WINS_CLIENT_PASSED profile=%s ELF=%d provider-calls=%d AD-borrows=%d",
		id, tuple.Library.ELFClass, provider.calls.Load(), borrowed.Load())
}
