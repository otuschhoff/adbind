//go:build linux

package sssdifp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/queryaccess"
)

const (
	ifpDestination = "org.freedesktop.sssd.infopipe"
	ifpRoot        = "/org/freedesktop/sssd/infopipe"
	ifpUser        = ifpDestination + ".Users.User"
	ifpGroup       = ifpDestination + ".Groups.Group"
	ifpDomain      = ifpDestination + ".Domains"
	ifpAlice       = ifpRoot + "/Users/example_2etest/20001"
	ifpBob         = ifpRoot + "/Users/example_2etest/20002"
	ifpPrimary     = ifpRoot + "/Groups/example_2etest/21001"
	ifpExtra       = ifpRoot + "/Groups/example_2etest/21002"
	ifpDomainPath  = ifpRoot + "/Domains/example_2etest"
)

type ifpSourceFile struct {
	Path        string `json:"path"`
	URL         string `json:"url"`
	SHA256      string `json:"sha256"`
	GitBlobSHA1 string `json:"git_blob_sha1"`
}

type ifpClientReceipt struct {
	Profile      string           `json:"profile"`
	ImageID      string           `json:"image_id"`
	ELFClass     int              `json:"elf_class"`
	Module       string           `json:"module"`
	CallerSHA256 string           `json:"caller_sha256"`
	NativeTools  []string         `json:"native_tools"`
	Libraries    []ifpReceiptFile `json:"libraries"`
	Packages     []struct {
		URL, Filename, SHA256 string
	} `json:"packages"`
}

type ifpReceiptFile struct {
	Path, SHA256 string
}

type ifpInventory struct {
	Schema  int                `json:"schema"`
	Clients []ifpClientReceipt `json:"clients"`
}

type ifpXML struct {
	Interfaces []struct {
		Name    string `xml:"name,attr"`
		Methods []struct {
			Name string `xml:"name,attr"`
			Args []struct {
				Type      string `xml:"type,attr"`
				Direction string `xml:"direction,attr"`
			} `xml:"arg"`
		} `xml:"method"`
		Properties []struct {
			Name   string `xml:"name,attr"`
			Type   string `xml:"type,attr"`
			Access string `xml:"access,attr"`
		} `xml:"property"`
	} `xml:"interface"`
}

func ifpReadJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := readFixtureFile(t, path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, value); err != nil {
		t.Fatal(err)
	}
}

func TestInfoPipeSourceReceipt(t *testing.T) {
	var receipt struct {
		Schema   int
		Clients  []ifpClientReceipt `json:"stock_clients"`
		Consumer struct {
			Path, SHA256 string
		} `json:"independent_public_client"`
		Sources []struct {
			Commit, Version string
			Profiles        []string
			Files           []ifpSourceFile
			Absent          []string `json:"upstream_absent"`
		}
	}
	ifpReadJSON(t, "../protocol/testdata/query_profiles/sssd_ifp_sources.json", &receipt)
	var catalog struct {
		Profiles []struct {
			ID     string
			Source struct{ Commit, Version string } `json:"sssd_source"`
		}
	}
	ifpReadJSON(t, "../protocol/testdata/query_profiles/catalog.json", &catalog)
	seen := map[string]bool{}
	if receipt.Schema != 1 || len(receipt.Sources) != 7 {
		t.Fatal("seven immutable source commits required")
	}
	upstream, openErr := os.OpenRoot("testdata/upstream")
	if openErr != nil {
		t.Fatal(openErr)
	}
	t.Cleanup(func() {
		if closeErr := upstream.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	// Git object IDs are provenance metadata; SHA-256 independently checks the bytes.
	gitWork, absErr := filepath.Abs(t.TempDir())
	if absErr != nil {
		t.Fatal(absErr)
	}
	for _, source := range receipt.Sources {
		files := map[string]bool{}
		for _, file := range source.Files {
			path := filepath.Join(source.Commit, file.Path)
			data, readErr := upstream.ReadFile(path)
			if readErr != nil {
				t.Fatal(readErr)
			}
			sha := sha256.Sum256(data)
			git := exec.CommandContext(t.Context(), "git", "hash-object", "--no-filters", "--stdin")
			git.Dir = gitWork
			git.Env = []string{
				"GIT_CEILING_DIRECTORIES=" + filepath.Dir(gitWork),
				"GIT_DEFAULT_HASH=sha1",
				"GIT_CONFIG_NOSYSTEM=1",
				"GIT_CONFIG_GLOBAL=/dev/null",
			}
			git.Stdin = bytes.NewReader(data)
			blob, hashErr := git.Output()
			if hashErr != nil {
				t.Fatalf("read Git blob ID for %s: %v", path, hashErr)
			}
			if file.SHA256 != hex.EncodeToString(sha[:]) || file.GitBlobSHA1+"\n" != string(blob) ||
				file.URL != "https://raw.githubusercontent.com/SSSD/sssd/"+source.Commit+"/"+file.Path || files[file.Path] {
				t.Fatal("original source bytes/provenance mismatch", path)
			}
			files[file.Path] = true
		}
		for _, path := range []string{
			"src/responder/ifp/ifp_iface/ifp_iface.xml",
			"src/responder/ifp/ifp_users.c", "src/responder/ifp/ifp_groups.c",
			"src/responder/ifp/ifp_domains.c", "src/sbus/sbus_opath.c",
			"src/sbus/sbus_errors.c", "src/sbus/interface/sbus_properties.c",
		} {
			if !files[path] {
				t.Fatal("missing original ABI evidence", path)
			}
		}
		for _, id := range source.Profiles {
			valid := false
			for _, profile := range catalog.Profiles {
				if profile.ID == id {
					valid = source.Commit == profile.Source.Commit && source.Version == profile.Source.Version
				}
			}
			if !valid || seen[id] {
				t.Fatal("profile/source mismatch", id)
			}
			seen[id] = true
		}
	}
	if len(seen) != 8 {
		t.Fatal("all eight frozen profiles required")
	}
	if len(receipt.Clients) != 8 {
		t.Fatal("all eight measured independent client receipts required")
	}
	clientSeen := map[string]bool{}
	for _, client := range receipt.Clients {
		if !seen[client.Profile] || clientSeen[client.Profile] || len(client.Libraries) == 0 ||
			!strings.HasPrefix(client.ImageID, "sha256:") || len(client.ImageID) != 71 {
			t.Fatal("invalid original client receipt", client.Profile)
		}
		clientSeen[client.Profile] = true
		if (client.Profile == "debian12-i386") != (client.ELFClass == 1) {
			t.Fatal("original caller ABI mismatch", client.Profile, client.ELFClass)
		}
		for _, file := range client.Libraries {
			hash, err := hex.DecodeString(file.SHA256)
			if err != nil || len(hash) != sha256.Size || !filepath.IsAbs(file.Path) {
				t.Fatal("invalid library digest/path", file)
			}
		}
	}
	data, err := os.ReadFile("testdata/sifp-client.c")
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256(data)
	if receipt.Consumer.Path != "pkg/sssdifp/testdata/sifp-client.c" || receipt.Consumer.SHA256 != hex.EncodeToString(hash[:]) {
		t.Fatal("independent public-header consumer provenance mismatch")
	}
}

func TestStockInfoPipeMatrix(t *testing.T) {
	inventoryPath := os.Getenv("ADBIND_SSSD_IFP_CLIENT_INVENTORY")
	if inventoryPath == "" {
		t.Skip("set ADBIND_SSSD_IFP_CLIENT_INVENTORY for the frozen eight-image private-bus matrix")
	}
	var inventory ifpInventory
	ifpReadJSON(t, inventoryPath, &inventory)
	if inventory.Schema != 1 || len(inventory.Clients) != 8 {
		t.Fatal("strict eight-client inventory required")
	}
	var frozen struct {
		Clients []ifpClientReceipt `json:"stock_clients"`
	}
	ifpReadJSON(t, "../protocol/testdata/query_profiles/sssd_ifp_sources.json", &frozen)
	if !reflect.DeepEqual(inventory.Clients, frozen.Clients) {
		t.Fatal("external client inventory differs from the frozen repository receipts")
	}
	var owned struct {
		Tuples []struct {
			ID      string `json:"id"`
			ImageID string `json:"image_id"`
		} `json:"tuples"`
	}
	original := os.Getenv("ADBIND_SSSD_IFP_ORIGINAL_INVENTORY")
	if original == "" {
		t.Fatal("ADBIND_SSSD_IFP_ORIGINAL_INVENTORY must identify the original owned images")
	}
	ifpReadJSON(t, original, &owned)
	root := filepath.Dir(inventoryPath)
	outputRoot, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if closeErr := outputRoot.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	})
	repo, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	stage, err := os.MkdirTemp(".", ".ifp-candidate-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if removeErr := os.RemoveAll(stage); removeErr != nil {
			t.Error(removeErr)
		}
	})
	binary, err := filepath.Abs(filepath.Join(stage, "ifp-candidate.test"))
	if err != nil {
		t.Fatal(err)
	}
	race := os.Getenv("ADBIND_SSSD_IFP_RACE") == "1"
	cgo := "0"
	var build *exec.Cmd
	if race {
		build = exec.CommandContext(t.Context(), "go", "test", "-c", "-race", "-o", "ifp-candidate.test", "..")
		cgo = "1"
	} else {
		build = exec.CommandContext(t.Context(), "go", "test", "-c", "-o", "ifp-candidate.test", "..")
	}
	build.Dir = stage
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=amd64", "CGO_ENABLED="+cgo)
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build private-bus candidate: %v\n%s", err, output)
	}
	type measuredClient struct {
		Profile, ImageID, LogFile, LogSHA256 string
		ELFClass                             int
		Passed                               bool
	}
	results := struct {
		Schema                 int
		Status                 string
		Race                   bool
		Transport, Backend     string
		HostBus, LiveDirectory bool
		Clients                []measuredClient
	}{
		Schema: 1, Race: race,
		Transport: "explicit isolated EXTERNAL dbus-daemon Unix sockets; original stock clients in read-only network-disabled owned images",
		Backend:   "synthetic typed identityquery fixture only",
	}
	t.Cleanup(func() {
		results.Status = "failed-or-incomplete"
		if !t.Failed() && len(results.Clients) == 8 {
			results.Status = "passed-private-bus-qualification-not-production-or-live-directory"
		}
		data, err := json.MarshalIndent(results, "", "  ")
		if err != nil {
			t.Error(err)
			return
		}
		name := "qualification-receipt.json"
		if results.Race {
			name = "qualification-receipt-race.json"
		}
		if err := outputRoot.WriteFile(name, append(data, '\n'), 0o644); err != nil {
			t.Error(err)
		}
	})
	seen := map[string]bool{}
	busFolder := fmt.Sprintf(".lq066-bus-%d", os.Getpid())
	busRoot := filepath.Join(repo, busFolder)
	t.Cleanup(func() { _ = os.RemoveAll(busRoot) })
	repoRoot, rootErr := os.OpenRoot(repo)
	if rootErr != nil {
		t.Fatal(rootErr)
	}
	t.Cleanup(func() {
		if err := repoRoot.Close(); err != nil {
			t.Error(err)
		}
	})
	for _, client := range inventory.Clients {
		t.Run(client.Profile, func(t *testing.T) {
			if seen[client.Profile] || !strings.HasPrefix(client.ImageID, "sha256:") {
				t.Fatal("duplicate profile or mutable image")
			}
			seen[client.Profile] = true
			if !slices.ContainsFunc(owned.Tuples, func(tuple struct {
				ID      string `json:"id"`
				ImageID string `json:"image_id"`
			},
			) bool {
				return tuple.ID == client.Profile && tuple.ImageID == client.ImageID
			}) {
				t.Fatal("client not in original owned image inventory")
			}
			busRelative := filepath.Join(busFolder, client.Profile)
			busDir := filepath.Join(repo, busRelative)
			if err := repoRoot.MkdirAll(busRelative, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := repoRoot.Chmod(busRelative, 0o777); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(busDir) })
			ifpStartBus(t, busDir)
			ctx, cancel := context.WithTimeout(t.Context(), 160*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none", "--read-only")
			command.Args = append(command.Args,
				"--env", "ADBIND_SSSD_IFP_CONTAINER="+client.Profile,
				"--env", "DBUS_SYSTEM_BUS_ADDRESS=unix:path=/work/b",
				"--env", "TMPDIR=/work",
				"--env", "LD_LIBRARY_PATH=/restored/usr/lib/"+ifpArchitecture(client.Profile)+"-linux-gnu:/restored/usr/lib64:/restored/usr/lib")
			for _, bind := range []struct {
				source, target string
				writable       bool
			}{
				{source: binary, target: "/candidate"},
				{source: inventoryPath, target: "/ifp-inventory.json"},
				{source: filepath.Join(root, client.Profile, "root"), target: "/restored"},
				{source: filepath.Join(root, client.Profile, "work"), target: "/clients"},
				{source: busDir, target: "/work", writable: true},
			} {
				if !filepath.IsAbs(bind.source) || strings.ContainsAny(bind.source, ",\"\r\n\x00") {
					t.Fatalf("invalid Docker bind source: %q", bind.source)
				}
				mount := "type=bind,src=" + bind.source + ",dst=" + bind.target
				if !bind.writable {
					mount += ",readonly"
				}
				command.Args = append(command.Args, "--mount", mount)
			}
			command.Args = append(command.Args, "--", client.ImageID, "/candidate", "-test.run", "^TestStockInfoPipeContainer$", "-test.v", "-test.timeout=150s")
			output, err := command.CombinedOutput()
			t.Logf("profile=%s image=%s original-ELF=%d\n%s", client.Profile, client.ImageID, client.ELFClass, output)
			logName := "qualification.log"
			if results.Race {
				logName = "qualification-race.log"
			}
			logPath := filepath.Join(client.Profile, logName)
			if writeErr := outputRoot.WriteFile(logPath, output, 0o644); writeErr != nil {
				t.Fatal(writeErr)
			}
			hash := sha256.Sum256(output)
			results.Clients = append(results.Clients, measuredClient{
				Profile: client.Profile, ImageID: client.ImageID,
				LogFile: logPath, LogSHA256: hex.EncodeToString(hash[:]),
				ELFClass: client.ELFClass, Passed: err == nil,
			})
			if err != nil {
				t.Fatal("genuine private-bus qualification failed", err)
			}
		})
	}
}

func ifpArchitecture(profile string) string {
	if strings.HasSuffix(profile, "-i386") {
		return "i386"
	}
	return "x86_64"
}

func ifpStartBus(t *testing.T, dir string) {
	t.Helper()
	busRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := busRoot.Close(); err != nil {
			t.Error(err)
		}
	})
	path := filepath.Join(dir, "b")
	config := `<busconfig><type>system</type><listen>unix:path=` + path + `</listen><auth>EXTERNAL</auth>` +
		`<policy context="default"><allow user="*"/><allow own="*"/><allow send_destination="*"/><allow receive_sender="*"/></policy></busconfig>`
	if err := busRoot.WriteFile("bus.conf", []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("dbus-daemon", "--nofork", "--nopidfile", "--config-file=bus.conf")
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	deadline := time.Now().Add(5 * time.Second)
	for {
		conn, err := net.Dial("unix", path)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("private bus never became responsive: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := busRoot.Chmod("b", 0o666); err != nil {
		t.Fatal(err)
	}
}

func ifpFixture(t *testing.T, profile string, allowed []uint32, unavailable *atomic.Bool) (*Service, *atomic.Int64) {
	t.Helper()
	base, _ := querytest.New(t)
	t.Cleanup(base.Retire)
	var calls atomic.Int64
	borrow := func(ctx context.Context, fn func(context.Context, *identityquery.Service) error) error {
		calls.Add(1)
		if unavailable != nil && unavailable.Load() {
			return errors.New("synthetic provider unavailable")
		}
		return fn(ctx, base)
	}
	policy, err := queryaccess.NewPolicy(queryaccess.InfoPipe, allowed)
	if err != nil {
		t.Fatal(err)
	}
	service, err := Start(t.Context(), Options{
		Socket: "/work/b", Profile: profile, Borrow: borrow,
		Policy: policy, Limits: netutil.Limits{},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := service.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return service, &calls
}

func TestStockInfoPipeContainer(t *testing.T) {
	profile := os.Getenv("ADBIND_SSSD_IFP_CONTAINER")
	if profile == "" {
		t.Skip("private owned-image entry point")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("container entry point must not acquire the host bus", err)
	}
	var inventory ifpInventory
	ifpReadJSON(t, "/ifp-inventory.json", &inventory)
	index := slices.IndexFunc(inventory.Clients, func(c ifpClientReceipt) bool { return c.Profile == profile })
	if index < 0 {
		t.Fatal("missing frozen client receipt")
	}
	client := inventory.Clients[index]
	for _, library := range client.Libraries {
		data, err := os.ReadFile(library.Path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != library.SHA256 {
			t.Fatal("original client/library digest mismatch", library.Path)
		}
	}
	if client.Module != "" {
		data, err := os.ReadFile(client.Module)
		if err != nil || len(data) < 5 || int(data[4]) != client.ELFClass {
			t.Fatal("genuine SIFP ELF class mismatch", err)
		}
		data, err = os.ReadFile("/clients/sifp-client")
		if err != nil || len(data) < 5 || int(data[4]) != client.ELFClass {
			t.Fatal("public-header caller does not match original library ABI", err)
		}
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != client.CallerSHA256 {
			t.Fatal("independent original-public-header caller digest mismatch")
		}
	}
	var outage atomic.Bool
	service, calls := ifpFixture(t, profile, []uint32{0}, &outage)
	_ = service
	conn, err := dbus.Connect("unix:path=/work/b")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	var verifiedUID uint32
	if err := conn.BusObject().CallWithContext(t.Context(), "org.freedesktop.DBus.GetConnectionUnixUser", 0,
		conn.Names()[0]).Store(&verifiedUID); err != nil || verifiedUID != 0 {
		t.Fatal("private daemon did not independently verify root sender UID", verifiedUID, err)
	}
	object := func(path string) dbus.BusObject { return conn.Object(ifpDestination, dbus.ObjectPath(path)) }
	call := func(path, method string, args ...any) *dbus.Call {
		return object(path).CallWithContext(t.Context(), method, 0, args...)
	}
	errorName := func(reply *dbus.Call) string {
		var dbusError dbus.Error
		if !errors.As(reply.Err, &dbusError) {
			t.Fatalf("expected D-Bus error, got %v", reply.Err)
		}
		return dbusError.Name
	}
	for _, path := range []string{ifpRoot, ifpRoot + "/Users", ifpRoot + "/Groups", ifpAlice, ifpPrimary, ifpDomainPath} {
		beforeIntrospection := calls.Load()
		var content string
		reply := call(path, "org.freedesktop.DBus.Introspectable.Introspect")
		if reply.Store(&content) != nil {
			t.Fatal("public wire introspection", path, reply.Err)
		}
		var node ifpXML
		if err := xml.Unmarshal([]byte(content), &node); err != nil {
			t.Fatal("invalid public introspection", err)
		}
		foundMethods, foundProperties := map[string]string{}, map[string]string{}
		for _, iface := range node.Interfaces {
			for _, property := range iface.Properties {
				if property.Access != "read" || property.Name == "extraAttributes" {
					t.Fatal("introspection advertises mutation or arbitrary attributes", path, property)
				}
				if strings.HasPrefix(iface.Name, ifpDestination) {
					foundProperties[iface.Name+"."+property.Name] = property.Type
				}
			}
			for _, method := range iface.Methods {
				if strings.HasPrefix(iface.Name, ifpDestination) &&
					!slices.Contains([]string{"FindByName", "FindByID", "ListDomains", "FindDomainByName"}, method.Name) {
					t.Fatal("introspection advertises unapproved method", path, iface.Name, method.Name)
				}
				if strings.HasPrefix(iface.Name, ifpDestination) {
					parts := make([]string, 0, len(method.Args))
					for _, arg := range method.Args {
						parts = append(parts, arg.Direction+":"+arg.Type)
					}
					foundMethods[iface.Name+"."+method.Name] = strings.Join(parts, " ")
				}
			}
		}
		expectedMethods, expectedProperties := map[string]string{}, map[string]string{}
		switch path {
		case ifpRoot:
			expectedMethods[ifpDestination+".FindDomainByName"] = "in:s out:o"
			expectedMethods[ifpDestination+".ListDomains"] = "out:ao"
		case ifpRoot + "/Users":
			expectedMethods[ifpDestination+".Users.FindByName"] = "in:s out:o"
			expectedMethods[ifpDestination+".Users.FindByID"] = "in:u out:o"
		case ifpRoot + "/Groups":
			expectedMethods[ifpDestination+".Groups.FindByName"] = "in:s out:o"
			expectedMethods[ifpDestination+".Groups.FindByID"] = "in:u out:o"
		case ifpAlice:
			for name, signature := range map[string]string{
				"name": "s", "uidNumber": "u", "gidNumber": "u", "gecos": "s",
				"homeDirectory": "s", "loginShell": "s", "groups": "ao", "domain": "o", "domainname": "s",
			} {
				expectedProperties[ifpUser+"."+name] = signature
			}
		case ifpPrimary:
			for name, signature := range map[string]string{"name": "s", "gidNumber": "u", "users": "ao"} {
				expectedProperties[ifpGroup+"."+name] = signature
			}
		case ifpDomainPath:
			expectedProperties[ifpDomain+".name"] = "s"
		}
		if !reflect.DeepEqual(foundMethods, expectedMethods) || !reflect.DeepEqual(foundProperties, expectedProperties) {
			t.Fatal("approved introspection ABI mismatch", path, foundMethods, foundProperties)
		}
		if (path == ifpRoot || path == ifpRoot+"/Users" || path == ifpRoot+"/Groups") && calls.Load() != beforeIntrospection {
			t.Fatal("static collection introspection reached provider")
		}
	}
	for _, query := range []struct {
		Path, Method, Expected string
		Argument               any
	}{
		{ifpRoot + "/Users", ifpDestination + ".Users.FindByName", ifpAlice, "alice"},
		{ifpRoot + "/Users", ifpDestination + ".Users.FindByName", ifpAlice, "alice@example.test"},
		{ifpRoot + "/Users", ifpDestination + ".Users.FindByID", ifpAlice, uint32(20001)},
		{ifpRoot + "/Groups", ifpDestination + ".Groups.FindByName", ifpPrimary, "primary"},
		{ifpRoot + "/Groups", ifpDestination + ".Groups.FindByID", ifpExtra, uint32(21002)},
		{ifpRoot, ifpDestination + ".FindDomainByName", ifpDomainPath, "example.test"},
		{ifpRoot, ifpDestination + ".FindDomainByName", ifpDomainPath, "EXAMPLE.TEST"},
	} {
		reply := call(query.Path, query.Method, query.Argument)
		var path dbus.ObjectPath
		if reply.Err != nil || reply.Store(&path) != nil || string(path) != query.Expected || dbus.SignatureOf(reply.Body...).String() != "o" {
			t.Fatalf("path/signature %s: %#v %v", query.Method, reply.Body, reply.Err)
		}
		t.Logf("wire %s %T -> o %s", query.Method, query.Argument, path)
	}
	var domains []dbus.ObjectPath
	reply := call(ifpRoot, ifpDestination+".ListDomains")
	if reply.Store(&domains) != nil || dbus.SignatureOf(reply.Body...).String() != "ao" || !slices.Equal(domains, []dbus.ObjectPath{dbus.ObjectPath(ifpDomainPath)}) {
		t.Fatal("minimal ListDomains ABI", reply.Body, reply.Err)
	}
	for _, check := range []struct {
		Path, Interface, Name, Signature string
		Value                            any
	}{
		{ifpAlice, ifpUser, "name", "s", "alice@example.test"},
		{ifpAlice, ifpUser, "uidNumber", "u", uint32(20001)},
		{ifpAlice, ifpUser, "gidNumber", "u", uint32(21001)},
		{ifpAlice, ifpUser, "gecos", "s", "Alice Example"},
		{ifpAlice, ifpUser, "homeDirectory", "s", "/home/alice"},
		{ifpAlice, ifpUser, "loginShell", "s", "/bin/bash"},
		{ifpAlice, ifpUser, "domain", "o", dbus.ObjectPath(ifpDomainPath)},
		{ifpAlice, ifpUser, "domainname", "s", "example.test"},
		{ifpPrimary, ifpGroup, "name", "s", "primary@example.test"},
		{ifpPrimary, ifpGroup, "gidNumber", "u", uint32(21001)},
		{ifpDomainPath, ifpDomain, "name", "s", "example.test"},
	} {
		var value dbus.Variant
		reply := call(check.Path, "org.freedesktop.DBus.Properties.Get", check.Interface, check.Name)
		if reply.Store(&value) != nil || value.Signature().String() != check.Signature || fmt.Sprint(value.Value()) != fmt.Sprint(check.Value) {
			t.Fatalf("typed property %s: %#v %v", check.Name, reply.Body, reply.Err)
		}
	}
	for _, check := range []struct {
		Path, Interface, Name string
		Expected              []dbus.ObjectPath
	}{
		{ifpAlice, ifpUser, "groups", []dbus.ObjectPath{dbus.ObjectPath(ifpPrimary), dbus.ObjectPath(ifpExtra)}},
		{ifpBob, ifpUser, "groups", []dbus.ObjectPath{dbus.ObjectPath(ifpPrimary), dbus.ObjectPath(ifpExtra)}},
		{ifpPrimary, ifpGroup, "users", []dbus.ObjectPath{dbus.ObjectPath(ifpAlice)}},
		{ifpExtra, ifpGroup, "users", []dbus.ObjectPath{dbus.ObjectPath(ifpAlice), dbus.ObjectPath(ifpBob)}},
	} {
		var value dbus.Variant
		reply := call(check.Path, "org.freedesktop.DBus.Properties.Get", check.Interface, check.Name)
		if reply.Store(&value) != nil || value.Signature().String() != "ao" {
			t.Fatal("membership signature", reply.Body, reply.Err)
		}
		got, ok := value.Value().([]dbus.ObjectPath)
		if !ok || !slices.Equal(got, check.Expected) {
			t.Fatal("membership object paths", check.Name, got)
		}
	}
	for _, target := range []struct{ Path, Interface string }{{ifpAlice, ifpUser}, {ifpPrimary, ifpGroup}, {ifpDomainPath, ifpDomain}} {
		var attrs map[string]dbus.Variant
		reply := call(target.Path, "org.freedesktop.DBus.Properties.GetAll", target.Interface)
		if reply.Store(&attrs) != nil || dbus.SignatureOf(reply.Body...).String() != "a{sv}" {
			t.Fatal("GetAll dictionary ABI", reply.Body, reply.Err)
		}
		if _, ok := attrs["extraAttributes"]; ok {
			t.Fatal("GetAll exposed arbitrary directory attributes")
		}
		if _, ok := attrs["uniqueID"]; ok {
			t.Fatal("GetAll fabricated unavailable SYSDB_UUID from SID")
		}
	}
	before := calls.Load()
	for _, rejected := range []struct {
		Path, Method string
		Args         []any
	}{
		{ifpAlice, "org.freedesktop.DBus.Properties.Get", []any{ifpUser, "extraAttributes"}},
		{ifpAlice, "org.freedesktop.DBus.Properties.Get", []any{ifpUser, "userPassword"}},
		{ifpAlice, "org.freedesktop.DBus.Properties.Get", []any{ifpUser, "uniqueID"}},
		{ifpPrimary, "org.freedesktop.DBus.Properties.Get", []any{ifpGroup, "groups"}},
		{ifpAlice, "org.freedesktop.DBus.Properties.Get", []any{"org.example.Unknown", "name"}},
		{ifpAlice, "org.freedesktop.DBus.Properties.GetAll", []any{"org.example.Unknown"}},
		{ifpAlice, "org.freedesktop.DBus.Properties.Set", []any{ifpUser, "name", dbus.MakeVariant("changed")}},
		{ifpAlice, ifpUser + ".UpdateGroupsList", nil},
		{ifpPrimary, ifpGroup + ".UpdateMemberList", nil},
		{ifpAlice, ifpDestination + ".Cache.Object.Store", nil},
		{ifpAlice, ifpDestination + ".Cache.Object.Remove", nil},
		{ifpDomainPath, ifpDestination + ".Domains.Domain.RefreshAccessRules", nil},
		{ifpDomainPath, ifpDestination + ".Domains.Domain.IsOnline", nil},
		{ifpRoot + "/Users", ifpDestination + ".Users.ListByName", []any{"*", uint32(10)}},
		{ifpRoot + "/Groups", ifpDestination + ".Groups.ListByName", []any{"*", uint32(10)}},
		{ifpRoot + "/Users", ifpDestination + ".Users.FindByCertificate", []any{"arbitrary"}},
		{ifpRoot + "/Users", ifpDestination + ".Users.FindByID", []any{"20001"}},
		{ifpRoot + "/not_an_object", "org.freedesktop.DBus.Properties.Get", []any{ifpUser, "name"}},
	} {
		reply := call(rejected.Path, rejected.Method, rejected.Args...)
		if reply.Err == nil {
			t.Fatalf("unsupported request accepted: %s %s", rejected.Path, rejected.Method)
		}
		t.Logf("rejected %s %s: %s", rejected.Path, rejected.Method, errorName(reply))
	}
	if calls.Load() != before {
		t.Fatal("unsupported/property/signature errors reached provider", before, calls.Load())
	}
	ifpStockCalls(t, client, false)
	ifpStockCalls(t, client, true)
	ifpStockFindPaths(t, client)
	ifpStockErrors(t, client)
	if client.Module != "" {
		localBefore := calls.Load()
		output, err := ifpStockCommand(t, client, 0, "user-id", "20001")
		if err == nil || !bytes.Contains(output, []byte("org.freedesktop.DBus.Error.InvalidArgs")) {
			t.Fatal("original uint64 UID convenience helper was not rejected against XML uint32 ABI", string(output), err)
		}
		if calls.Load() != localBefore {
			t.Fatal("original convenience helper's incorrect uint64 signature reached provider")
		}
	}
	before = calls.Load()
	ifpDeniedUID(t, client)
	if calls.Load() != before {
		t.Fatal("transport-verified unauthorized sender reached provider")
	}
	var absent dbus.ObjectPath
	missing := call(ifpRoot+"/Users", ifpDestination+".Users.FindByName", "missing")
	if missing.Store(&absent) == nil || errorName(missing) != "sbus.Error.NotFound" {
		t.Fatal("absence not represented as NotFound", missing.Err)
	}
	for _, missingObject := range []struct{ Path, Interface string }{
		{ifpRoot + "/Users/example_2etest/29999", ifpUser},
		{ifpRoot + "/Groups/example_2etest/29999", ifpGroup},
	} {
		reply := call(missingObject.Path, "org.freedesktop.DBus.Properties.Get", missingObject.Interface, "name")
		if reply.Err == nil || errorName(reply) != "sbus.Error.NotFound" {
			t.Fatal("well-formed missing identity object not represented as NotFound", missingObject.Path, reply.Err)
		}
	}
	ifpStockLookupError(t, client, "missing", "sbus.Error.NotFound", false)
	if name := errorName(call(ifpRoot, ifpDestination+".FindDomainByName", "missing.test")); name != "sbus.Error.Errno" {
		t.Fatal("missing discovery domain must preserve original ERR_DOMAIN_NOT_FOUND mapping", name)
	}
	outage.Store(true)
	failed := call(ifpRoot+"/Users", ifpDestination+".Users.FindByName", "alice")
	if failed.Err == nil || errorName(failed) == "sbus.Error.NotFound" {
		t.Fatal("outage collapsed into absence", failed.Err)
	}
	ifpStockLookupError(t, client, "alice", "sbus.Error.NotFound", true)
	outage.Store(false)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			name := "alice"
			if i%2 != 0 {
				name = "missing"
			}
			reply := object(ifpRoot+"/Users").CallWithContext(t.Context(), ifpDestination+".Users.FindByName", 0, name)
			if (i%2 == 0) != (reply.Err == nil) {
				t.Errorf("parallel query/error crossover: %s %v", name, reply.Err)
			}
		}(i)
	}
	wg.Wait()
	t.Run("parallel-original-clients", func(t *testing.T) {
		for i := 0; i < 4; i++ {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				if i%2 == 0 {
					ifpStockCalls(t, client, true)
				} else {
					ifpStockErrors(t, client)
				}
			})
		}
	})
	t.Logf("PASS real EXTERNAL sender root allowed / uid 65534 denied; private bus; no host bus or policy; provider borrows=%d", calls.Load())
}

func ifpStockCommand(t *testing.T, client ifpClientReceipt, uid uint32, args ...string) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cmd, err := ifpStockInvocation(ctx, client, args)
	if err != nil {
		t.Fatal(err)
	}
	if uid != 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid}}
	}
	output, err := cmd.CombinedOutput()
	t.Logf("stock=%s ELF=%d UID=%d args=%v result=%q error=%v", client.Profile, client.ELFClass, uid, args, output, err)
	return output, err
}

func ifpStockInvocation(ctx context.Context, client ifpClientReceipt, args []string) (*exec.Cmd, error) {
	if client.Module != "" {
		return ifpSimpleInvocation(ctx, client, args)
	}

	var cmd *exec.Cmd
	switch client.Profile {
	case "ubuntu2404-amd64", "debian13-amd64", "leap16-amd64":
		cmd = exec.CommandContext(ctx, "/restored/usr/bin/gdbus", "call")
	case "rocky9-amd64":
		cmd = exec.CommandContext(ctx, "/usr/bin/gdbus", "call")
	case "fedora44-amd64":
		cmd = exec.CommandContext(ctx, "/usr/sbin/gdbus", "call")
	default:
		return nil, errors.New("no pinned GDBus executable for profile")
	}
	if !slices.Contains(client.NativeTools, cmd.Path) {
		return nil, errors.New("missing original stock GDBus")
	}
	prefix := []string{"call", "--address", "unix:path=/work/b", "--dest", ifpDestination, "--object-path"}
	if len(args) < 10 || !slices.Equal(args[:len(prefix)], prefix) ||
		!dbus.ObjectPath(args[6]).IsValid() || args[7] != "--method" {
		return nil, errors.New("invalid GDBus fixture call")
	}
	switch args[8] {
	case "org.freedesktop.DBus.Properties.Get", "org.freedesktop.DBus.Properties.GetAll",
		ifpDestination + ".Users.FindByName", ifpDestination + ".Users.FindByID",
		ifpDestination + ".Groups.FindByName", ifpDestination + ".Groups.FindByID",
		ifpDestination + ".FindDomainByName":
	default:
		return nil, fmt.Errorf("unexpected GDBus fixture method %q", args[8])
	}
	cmd.Args = append(cmd.Args, prefix[1:]...)
	for _, operand := range args[9:] {
		if strings.HasPrefix(operand, "-") {
			return nil, fmt.Errorf("unexpected GDBus option %q in method operands", operand)
		}
	}
	cmd.Args = append(cmd.Args, args[6], "--method", args[8])
	cmd.Args = append(cmd.Args, args[9:]...)
	return cmd, nil
}

func ifpSimpleInvocation(ctx context.Context, client ifpClientReceipt, args []string) (*exec.Cmd, error) {
	const amd64 = "/restored/usr/lib/x86_64-linux-gnu/libsss_simpleifp.so.0.1.1"
	const i386 = "/restored/usr/lib/i386-linux-gnu/libsss_simpleifp.so.0.1.1"
	var cmd *exec.Cmd
	switch {
	case client.ELFClass == 2 && client.Module == amd64:
		cmd = exec.CommandContext(ctx, "/clients/sifp-client", amd64)
	case client.ELFClass == 1 && client.Module == i386:
		cmd = exec.CommandContext(ctx, "/clients/sifp-client", i386)
	default:
		return nil, fmt.Errorf("unexpected stock SIFP module for %s", client.Profile)
	}
	// Match the adapter's positional operations and argument counts.
	if len(args) == 0 {
		return nil, errors.New("missing SIFP fixture operation")
	}
	var argc int
	switch args[0] {
	case "domains":
		argc = 1
	case "user-name", "user-id", "domain":
		argc = 2
	case "all":
		argc = 3
	case "get":
		argc = 4
	default:
		return nil, fmt.Errorf("unexpected SIFP fixture operation %q", args[0])
	}
	if len(args) != argc {
		return nil, fmt.Errorf("expected %d arguments for SIFP fixture operation %q", argc, args[0])
	}
	cmd.Args = append(cmd.Args, args...)
	return cmd, nil
}

func TestStockInfoPipeInvocation(t *testing.T) {
	t.Parallel()
	const module = "/restored/usr/lib/i386-linux-gnu/libsss_simpleifp.so.0.1.1"
	sifp := ifpClientReceipt{ELFClass: 1, Module: module}
	gdbus := ifpClientReceipt{Profile: "fedora44-amd64", NativeTools: []string{"/usr/sbin/gdbus"}}
	dbusArgs := []string{
		"call", "--address", "unix:path=/work/b", "--dest", ifpDestination,
		"--object-path", ifpAlice, "--method", "org.freedesktop.DBus.Properties.Get", ifpUser, "uidNumber",
	}
	for _, test := range []struct {
		name, path string
		client     ifpClientReceipt
		args, want []string
	}{
		{
			name: "pinned module", path: "/clients/sifp-client", client: sifp, args: []string{"user-id", "20001"},
			want: []string{"/clients/sifp-client", module, "user-id", "20001"},
		},
		{
			name: "pinned GDBus", path: "/usr/sbin/gdbus", client: gdbus, args: dbusArgs,
			want: append([]string{"/usr/sbin/gdbus"}, dbusArgs...),
		},
		{name: "module mismatch", client: ifpClientReceipt{ELFClass: 2, Module: module}, args: []string{"domains"}},
		{name: "unrecognized adapter operation", client: sifp, args: []string{"--help"}},
		{name: "missing stock executable", client: ifpClientReceipt{Profile: gdbus.Profile}, args: dbusArgs},
		{name: "option injection", client: gdbus, args: append(slices.Clone(dbusArgs), "--system")},
	} {
		t.Run(test.name, func(t *testing.T) {
			cmd, err := ifpStockInvocation(t.Context(), test.client, test.args)
			if test.want == nil {
				if err == nil {
					t.Fatal("accepted out-of-scope fixture invocation")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cmd.Path != test.path || !slices.Equal(cmd.Args, test.want) {
				t.Fatal(cmd.Args)
			}
		})
	}
}

func ifpStockCalls(t *testing.T, client ifpClientReceipt, single bool) {
	t.Helper()
	if client.Module != "" {
		ifpStockSimpleIFPCalls(t, client, single)
		return
	}
	method, tail := "org.freedesktop.DBus.Properties.GetAll", []string{ifpUser}
	if single {
		method, tail = "org.freedesktop.DBus.Properties.Get", []string{ifpUser, "uidNumber"}
	}
	args := append([]string{
		"call", "--address", "unix:path=/work/b", "--dest", ifpDestination,
		"--object-path", ifpAlice, "--method", method,
	}, tail...)
	output, err := ifpStockCommand(t, client, 0, args...)
	if err != nil || !bytes.Contains(output, []byte("uint32 20001")) {
		t.Fatal("stock GDBus Get/GetAll typed property", string(output), err)
	}
}

func ifpStockSimpleIFPCalls(t *testing.T, client ifpClientReceipt, single bool) {
	t.Helper()
	args := []string{"user-name", "alice"}
	if single {
		args = []string{"get", ifpAlice, ifpUser, "uidNumber"}
	}
	output, err := ifpStockCommand(t, client, 0, args...)
	if err != nil || !bytes.Contains(output, []byte("uidNumber:u=20001")) {
		t.Fatal("original libsss_simpleifp public Get/GetAll parser", string(output), err)
	}
	if single {
		return
	}
	for _, args := range [][]string{
		{"domain", "example.test"},
		{"domains"},
		{"all", ifpPrimary, ifpGroup},
		{"get", ifpPrimary, ifpGroup, "users"},
		{"get", ifpBob, ifpUser, "groups"},
		{"get", ifpExtra, ifpGroup, "users"},
	} {
		if output, err := ifpStockCommand(t, client, 0, args...); err != nil {
			t.Fatal("original public SIFP API", string(output), err)
		}
	}
}

func ifpDeniedUID(t *testing.T, client ifpClientReceipt) {
	t.Helper()
	var args []string
	if client.Module != "" {
		args = []string{"user-name", "alice"}
	} else {
		args = []string{
			"call", "--address", "unix:path=/work/b", "--dest", ifpDestination,
			"--object-path", ifpRoot + "/Users", "--method", ifpDestination + ".Users.FindByName", "alice",
		}
	}
	output, err := ifpStockCommand(t, client, 65534, args...)
	if err == nil || !bytes.Contains(output, []byte("org.freedesktop.DBus.Error.AccessDenied")) {
		t.Fatal("real sender uid 65534 was not rejected as AccessDenied", strconv.Quote(string(output)), err)
	}
}

func ifpStockErrors(t *testing.T, client ifpClientReceipt) {
	t.Helper()
	for _, check := range []struct{ Path, Interface, Property, Error string }{
		{ifpAlice, ifpUser, "userPassword", "org.freedesktop.DBus.Error.UnknownProperty"},
		{ifpAlice, ifpUser, "extraAttributes", "org.freedesktop.DBus.Error.UnknownProperty"},
		{ifpAlice, ifpUser, "uniqueID", "org.freedesktop.DBus.Error.UnknownProperty"},
		{ifpPrimary, ifpGroup, "groups", "org.freedesktop.DBus.Error.UnknownProperty"},
		{ifpAlice, "org.example.Unknown", "name", "org.freedesktop.DBus.Error.UnknownInterface"},
	} {
		var args []string
		if client.Module != "" {
			args = []string{"get", check.Path, check.Interface, check.Property}
		} else {
			args = []string{
				"call", "--address", "unix:path=/work/b", "--dest", ifpDestination,
				"--object-path", check.Path, "--method", "org.freedesktop.DBus.Properties.Get", check.Interface, check.Property,
			}
		}
		output, err := ifpStockCommand(t, client, 0, args...)
		if err == nil || !bytes.Contains(output, []byte(check.Error)) {
			t.Fatal("original client did not preserve exact public error", check.Property, string(output), err)
		}
	}
}

func ifpStockLookupError(t *testing.T, client ifpClientReceipt, name, expected string, reject bool) {
	t.Helper()
	args := []string{"user-name", name}
	if client.Module == "" {
		args = []string{
			"call", "--address", "unix:path=/work/b", "--dest", ifpDestination,
			"--object-path", ifpRoot + "/Users", "--method", ifpDestination + ".Users.FindByName", name,
		}
	}
	output, err := ifpStockCommand(t, client, 0, args...)
	matches := bytes.Contains(output, []byte(expected))
	if err == nil || matches == reject {
		t.Fatal("original client collapsed absence/outage", name, string(output), err)
	}
}

func ifpStockFindPaths(t *testing.T, client ifpClientReceipt) {
	t.Helper()
	for _, check := range []struct{ Path, Method, Argument, Signature, Expected string }{
		{ifpRoot + "/Users", ifpDestination + ".Users.FindByName", "alice", "s", ifpAlice},
		{ifpRoot + "/Users", ifpDestination + ".Users.FindByID", "20001", "u", ifpAlice},
		{ifpRoot + "/Groups", ifpDestination + ".Groups.FindByName", "primary", "s", ifpPrimary},
		{ifpRoot + "/Groups", ifpDestination + ".Groups.FindByID", "21002", "u", ifpExtra},
		{ifpRoot, ifpDestination + ".FindDomainByName", "example.test", "s", ifpDomainPath},
	} {
		if client.Module != "" {
			kind := "string:"
			if check.Signature == "u" {
				kind = "uint32:"
			}
			command := exec.CommandContext(t.Context(), "/usr/bin/dbus-send",
				"--bus=unix:path=/work/b", "--dest="+ifpDestination, "--type=method_call",
				"--print-reply", "--reply-timeout=5000")
			command.Args = append(command.Args, check.Path, check.Method, kind+check.Argument)
			output, err := command.CombinedOutput()
			t.Logf("stock dbus-send %s: %q", check.Method, output)
			if err != nil || !bytes.Contains(output, []byte(`object path "`+check.Expected+`"`)) {
				t.Fatal("stock dbus-send method ABI/path", string(output), err)
			}
			continue
		}
		arg := check.Argument
		if check.Signature == "u" {
			arg = "uint32 " + arg
		}
		args := []string{
			"call", "--address", "unix:path=/work/b", "--dest", ifpDestination,
			"--object-path", check.Path, "--method", check.Method, arg,
		}
		output, err := ifpStockCommand(t, client, 0, args...)
		if err != nil || !bytes.Contains(output, []byte("objectpath '"+check.Expected+"'")) {
			t.Fatal("stock GDBus method ABI/path", string(output), err)
		}
	}
}

func TestInfoPipeOriginalXMLPublicProperties(t *testing.T) {
	var receipt struct {
		Sources []struct{ Commit string }
	}
	ifpReadJSON(t, "../protocol/testdata/query_profiles/sssd_ifp_sources.json", &receipt)
	expected := map[string]map[string]string{
		ifpUser: {
			"name": "s", "uidNumber": "u", "gidNumber": "u", "gecos": "s", "homeDirectory": "s",
			"loginShell": "s", "uniqueID": "s", "groups": "ao", "domain": "o", "domainname": "s",
		},
		ifpGroup:  {"name": "s", "gidNumber": "u", "uniqueID": "s", "users": "ao", "groups": "ao"},
		ifpDomain: {"name": "s"},
	}
	for _, source := range receipt.Sources {
		data, err := os.ReadFile(filepath.Join("testdata/upstream", source.Commit, "src/responder/ifp/ifp_iface/ifp_iface.xml"))
		if err != nil {
			t.Fatal(err)
		}
		var node ifpXML
		if err := xml.Unmarshal(data, &node); err != nil {
			t.Fatal(err)
		}
		for iface, properties := range expected {
			found := map[string]string{}
			for _, entry := range node.Interfaces {
				if entry.Name != iface {
					continue
				}
				for _, property := range entry.Properties {
					if property.Access != "read" {
						t.Fatal("original public property not read-only")
					}
					found[property.Name] = property.Type
				}
			}
			for name, signature := range properties {
				if found[name] != signature {
					t.Fatal("original ABI changed", source.Commit, iface, name, found[name])
				}
				for _, iface := range node.Interfaces {
					for _, method := range iface.Methods {
						var want string
						switch {
						case (iface.Name == ifpDestination+".Users" || iface.Name == ifpDestination+".Groups") && method.Name == "FindByName":
							want = "in:s out:o"
						case (iface.Name == ifpDestination+".Users" || iface.Name == ifpDestination+".Groups") && method.Name == "FindByID":
							want = "in:u out:o"
						case iface.Name == ifpDestination && method.Name == "FindDomainByName":
							want = "in:s out:o"
						case iface.Name == ifpDestination && method.Name == "ListDomains":
							want = "out:ao"
						default:
							continue
						}
						parts := make([]string, 0, len(method.Args))
						for _, arg := range method.Args {
							parts = append(parts, arg.Direction+":"+arg.Type)
						}
						if strings.Join(parts, " ") != want {
							t.Fatal("original method ABI mismatch", source.Commit, iface.Name, method.Name, parts)
						}
					}
				}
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
