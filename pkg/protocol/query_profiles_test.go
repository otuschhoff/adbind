package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const queryProfileRoot = "testdata/query_profiles"

type frozenSource struct {
	Version      string `json:"version"`
	Commit       string `json:"commit"`
	HeaderSHA256 string `json:"header_sha256"`
}

type frozenProfile struct {
	ID            string       `json:"id"`
	Distro        string       `json:"distro"`
	ClientABI     string       `json:"client_abi"`
	ServerABI     string       `json:"server_abi"`
	Artifact      string       `json:"artifact"`
	SHA256        string       `json:"sha256"`
	NSSErrorMode  string       `json:"nss_error_mode"`
	WinbindSource frozenSource `json:"winbind_source"`
	SSSDSource    frozenSource `json:"sssd_source"`
}

type frozenLayout struct {
	Interface     int            `json:"interface"`
	MaxExtra      int            `json:"max_extra"`
	Endian        string         `json:"endian"`
	Sizes         map[string]int `json:"sizes"`
	Offsets       map[string]int `json:"offsets"`
	Commands      map[string]int `json:"commands"`
	RequestFlags  map[string]int `json:"request_flags"`
	HeaderSHA256  string         `json:"header_sha256"`
	VersionPacket string         `json:"version_request"`
	HeaderSize    int            `json:"header_size"`
	NSSVersion    int            `json:"nss_version"`
}

type frozenExchange struct {
	Direction string `json:"direction"`
	Socket    string `json:"socket"`
	Length    int    `json:"length"`
	Word1     int    `json:"word1"`
	Status    int    `json:"status"`
	Frame     string `json:"frame"`
}

type frozenNSSResult struct {
	Status      int      `json:"status"`
	Errno       int      `json:"errno"`
	FirstStatus int      `json:"first_status"`
	FirstErrno  int      `json:"first_errno"`
	Name        string   `json:"name"`
	UID         uint32   `json:"uid"`
	GID         uint32   `json:"gid"`
	Members     []string `json:"members"`
	Groups      []uint32 `json:"groups"`
}

type frozenReference struct {
	Architecture string            `json:"architecture"`
	ClientABI    string            `json:"client_abi"`
	Samba        string            `json:"samba"`
	SSSD         string            `json:"sssd"`
	Network      string            `json:"network"`
	Layout       frozenLayout      `json:"layout"`
	SSSDLayout   frozenLayout      `json:"sssd_layout"`
	Harness      map[string]string `json:"harness_sha256"`
	Binaries     map[string]struct {
		Path     string `json:"path"`
		SHA256   string `json:"sha256"`
		ELFClass int    `json:"elf_class"`
	} `json:"binaries"`
	Packages []struct {
		File          string `json:"file"`
		Package       string `json:"package"`
		Version       string `json:"version"`
		Architecture  string `json:"architecture"`
		SourcePackage string `json:"source_package"`
		SHA256        string `json:"sha256"`
	} `json:"package_archives"`
	Calls []struct {
		Name      string           `json:"name"`
		Arguments []string         `json:"arguments"`
		Result    json.RawMessage  `json:"result"`
		Exchanges []frozenExchange `json:"exchanges"`
	} `json:"calls"`
	Controls []struct {
		Module   string          `json:"module"`
		Case     string          `json:"case"`
		Result   frozenNSSResult `json:"result"`
		Commands []int           `json:"commands"`
	} `json:"client_controls"`
}

func queryProfiles(t *testing.T) []frozenProfile {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(queryProfileRoot, "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Schema   int             `json:"schema"`
		Status   string          `json:"status"`
		Profiles []frozenProfile `json:"profiles"`
		Rejected []struct {
			ID     string `json:"id"`
			Reason string `json:"reason"`
		} `json:"rejected"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatal(err)
	}
	if catalog.Schema != 1 || catalog.Status != "frozen-query-fixtures-not-runtime-support" || len(catalog.Profiles) != 8 || len(catalog.Rejected) < 8 {
		t.Fatalf("incomplete or overclaimed query profile catalog: %+v", catalog)
	}
	seen := make(map[string]bool)
	for _, profile := range catalog.Profiles {
		if seen[profile.ID] || profile.ID == "" || profile.Distro == "" {
			t.Fatalf("duplicate/incomplete profile: %+v", profile)
		}
		seen[profile.ID] = true
	}
	for _, rejected := range catalog.Rejected {
		if seen[rejected.ID] || rejected.ID == "" || rejected.Reason == "" {
			t.Fatalf("unsupported tuple accepted/undocumented: %+v", rejected)
		}
		seen[rejected.ID] = true
	}
	return catalog.Profiles
}

func validDigest(text string, size int) bool {
	value, err := hex.DecodeString(text)
	return err == nil && len(value) == size && strings.ToLower(text) == text
}

func frozenReferenceFor(profile frozenProfile) (frozenReference, error) {
	var result frozenReference
	if profile.ServerABI != "amd64" || profile.ClientABI != "amd64" && profile.ClientABI != "i386" {
		return result, fmt.Errorf("unqualified ABI tuple: %s/%s", profile.ClientABI, profile.ServerABI)
	}
	if filepath.Base(profile.Artifact) != profile.Artifact || profile.Artifact != profile.ID+".json" {
		return result, fmt.Errorf("unqualified artifact path %q", profile.Artifact)
	}
	for _, source := range []frozenSource{profile.WinbindSource, profile.SSSDSource} {
		if source.Version == "" || !validDigest(source.Commit, 20) || !validDigest(source.HeaderSHA256, 32) {
			return result, fmt.Errorf("unpinned source: %+v", source)
		}
	}
	data, err := os.ReadFile(filepath.Join(queryProfileRoot, profile.Artifact))
	if err != nil {
		return result, err
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != profile.SHA256 {
		return result, fmt.Errorf("fixture digest mismatch: %s", profile.ID)
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return result, err
	}
	if result.Network != "none" || result.Architecture != "x86_64" || result.ClientABI != profile.ClientABI ||
		result.Layout.Endian != "little" || result.SSSDLayout.Endian != "little" ||
		result.Layout.HeaderSHA256 != profile.WinbindSource.HeaderSHA256 || result.SSSDLayout.HeaderSHA256 != profile.SSSDSource.HeaderSHA256 {
		return result, fmt.Errorf("source/architecture/isolation mismatch: %s", profile.ID)
	}
	return result, nil
}

func TestFrozenQueryProfileSourceAndNativeABI(t *testing.T) {
	var v32, v33 []byte
	for _, profile := range queryProfiles(t) {
		t.Run(profile.ID, func(t *testing.T) {
			fixture, err := frozenReferenceFor(profile)
			if err != nil {
				t.Fatal(err)
			}
			layout := fixture.Layout
			if !strings.HasPrefix(fixture.Samba, "Version "+profile.WinbindSource.Version) ||
				fixture.SSSD != profile.SSSDSource.Version {
				t.Fatalf("source pins do not describe exercised daemons: %s / %s", fixture.Samba, fixture.SSSD)
			}
			wantPointer := 8
			if profile.ClientABI == "i386" {
				wantPointer = 4
			}
			if layout.Sizes["void *"] != wantPointer || layout.Sizes["uid_t"] != 4 || layout.Sizes["gid_t"] != 4 ||
				layout.Sizes["WINBINDD_PW"] != 1288 || layout.Sizes["WINBINDD_GR"] != 524 ||
				layout.Sizes["struct winbindd_response"] != 4008 || layout.Offsets["struct winbindd_response.extra_data"] != 4000 ||
				layout.MaxExtra != 128*1024 || layout.Offsets["WINBINDD_GR.gr_mem_ofs"] != 520 {
				t.Fatalf("unexpected independent C layout: %+v", layout)
			}
			data, extra, found := NativeRequestLayout(fixtureUint32(t, layout.Sizes["struct winbindd_request"]))
			if !found || data != layout.Offsets["struct winbindd_request.data"] || extra != layout.Offsets["struct winbindd_request.extra_len"] {
				t.Fatalf("native registry disagrees with source probe: %d/%d/%v, %+v", data, extra, found, layout)
			}
			commands, err := NativeCommands(layout.Interface)
			if err != nil {
				t.Fatal(err)
			}
			if len(commands) != layout.Commands["NUM_CMDS"] {
				t.Fatalf("native command count: Go %d / C %d", len(commands), layout.Commands["NUM_CMDS"])
			}
			for _, command := range commands {
				raw, exists := layout.Commands[command.Name]
				if !exists || raw != int(command.Wire) {
					t.Fatalf("native enum drift: %+v / C %d exists=%v", command, raw, exists)
				}
			}
			packet, err := hex.DecodeString(layout.VersionPacket)
			if err != nil || len(packet) != layout.Sizes["struct winbindd_request"] ||
				binary.LittleEndian.Uint32(packet[:4]) != fixtureUint32(t, len(packet)) || !bytes.Equal(packet[4:], make([]byte, len(packet)-4)) {
				t.Fatal("independent version-query fixture is not deterministic and padding-zeroed")
			}
			switch layout.Interface {
			case 32:
				v32 = packet
			case 33:
				v33 = packet
			}
			if fixture.SSSDLayout.HeaderSize != 16 || fixture.SSSDLayout.NSSVersion != 1 ||
				fixture.SSSDLayout.Commands["GET_VERSION"] != 1 || fixture.SSSDLayout.Commands["INITGR"] != 0x26 {
				t.Fatalf("SSSD header/active enum mismatch: %+v", fixture.SSSDLayout)
			}
			for _, disabled := range []string{"GETSPNAM", "GETSPUID", "INNETGR", "GETALIASBYNAME"} {
				if _, exists := fixture.SSSDLayout.Commands[disabled]; exists {
					t.Fatalf("disabled source command became a capability: %s", disabled)
				}
			}
			if len(fixture.Harness) != 9 || len(fixture.Packages) < 50 || len(fixture.Binaries) != 7 {
				t.Fatal("missing compiler/reference/package provenance")
			}
			root, err := os.OpenRoot(queryProfileRoot)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := root.Close(); err != nil {
					t.Error(err)
				}
			})
			for name, digest := range fixture.Harness {
				body, err := root.ReadFile(name)
				if err != nil {
					t.Fatal(err)
				}
				sum := sha256.Sum256(body)
				if hex.EncodeToString(sum[:]) != digest {
					t.Fatalf("reference evidence predates current harness: %s", name)
				}
			}
			for _, receipt := range fixture.Packages {
				if receipt.File == "" || receipt.Package == "" || receipt.Version == "" || receipt.SourcePackage == "" ||
					receipt.Architecture == "" || !validDigest(receipt.SHA256, 32) {
					t.Fatalf("incomplete package receipt: %+v", receipt)
				}
			}
			for name, binary := range fixture.Binaries {
				wantClass := 2
				if profile.ClientABI == "i386" && (name == "nss_sss" || name == "nss_winbind" || name == "libc") {
					wantClass = 1
				}
				if !strings.HasPrefix(binary.Path, "/usr/") || !validDigest(binary.SHA256, 32) ||
					binary.ELFClass != wantClass {
					t.Fatalf("incomplete stock binary receipt: %s %+v", name, binary)
				}
			}
		})
	}
	if len(v32) == 0 || !bytes.Equal(v32, v33) {
		t.Fatal("missing independent proof that v32/v33 initial packets cannot select the interface")
	}
}

func TestFrozenQueryClientOutcomesAndSSSDWire(t *testing.T) {
	for _, profile := range queryProfiles(t) {
		t.Run(profile.ID, func(t *testing.T) {
			fixture, err := frozenReferenceFor(profile)
			if err != nil {
				t.Fatal(err)
			}
			if len(fixture.Controls) != 14 || len(fixture.Calls) != 28 {
				t.Fatal("missing independent reference/client controls")
			}
			controlNames := make(map[string]bool)
			for module, cases := range map[string][]string{
				"sss":     {"notfound", "errno-2", "errno-5", "errno-11", "bad-command", "multiple-results", "short-record", "bad-version", "unavailable"},
				"winbind": {"notfound", "bad-version", "passwd", "group", "unavailable"},
			} {
				for _, name := range cases {
					controlNames[module+"/"+name] = true
				}
			}
			for _, control := range fixture.Controls {
				key := control.Module + "/" + control.Case
				if !controlNames[key] {
					t.Fatalf("duplicate or unqualified client control: %s", key)
				}
				delete(controlNames, key)
				wantStatus, wantErrno := 0, 0
				switch control.Case {
				case "errno-2":
					wantStatus, wantErrno = -1, 2
				case "errno-5":
					wantStatus, wantErrno = -1, 5
				case "errno-11":
					wantStatus, wantErrno = -2, 11
				case "bad-command":
					wantStatus, wantErrno = -1, 74
				case "multiple-results", "short-record":
					wantStatus, wantErrno = -2, 74
				case "bad-version":
					wantStatus = -1
					if control.Module == "sss" {
						wantErrno = 14
					}
				case "unavailable":
					wantStatus = -1
					if control.Module == "sss" {
						wantErrno = 2
					}
				case "passwd", "group":
					wantStatus = 1
					if control.Result.FirstStatus != -2 || control.Result.FirstErrno != 34 {
						t.Fatalf("caller-buffer retry not proven: %+v", control)
					}
					if control.Case == "passwd" {
						if control.Result.Name != "LQHOST\\lqfixture" || control.Result.UID != 20001 || control.Result.GID != 20001 {
							t.Fatalf("source-layout passwd oracle decoded incorrectly: %+v", control.Result)
						}
					} else if control.Result.Name != "LQHOST\\lqextra" || control.Result.GID != 20002 ||
						len(control.Result.Members) != 1 || control.Result.Members[0] != "LQHOST\\lqfixture" {
						t.Fatalf("source-layout group oracle decoded incorrectly: %+v", control.Result)
					}
				case "notfound":
				default:
					t.Fatalf("unexpected client control: %+v", control)
				}
				if control.Module == "sss" && profile.NSSErrorMode == "default-nss-plugin" && wantStatus == -1 {
					wantStatus, wantErrno = 0, 0
				} else if profile.NSSErrorMode != "default-nss-plugin" && profile.NSSErrorMode != "errno-preserving" {
					t.Fatalf("unknown NSS build profile: %s", profile.NSSErrorMode)
				}
				if control.Result.Status != wantStatus || control.Result.Errno != wantErrno {
					t.Fatalf("%s/%s: status/errno %d/%d, want %d/%d", control.Module, control.Case,
						control.Result.Status, control.Result.Errno, wantStatus, wantErrno)
				}
			}
			callNames := map[string]bool{
				"wbinfo-ping": true, "wbinfo-name-sid": true, "wbinfo-sid-name": true,
				"getent-passwd": true, "getent-group": true, "idmap-name-sid": true,
			}
			for _, module := range []string{"sss", "winbind"} {
				user, group := "lqfixture", "lqextra"
				if module == "winbind" {
					user, group = "LQHOST\\lqfixture", "LQHOST\\lqfixture"
				}
				for _, suffix := range []string{
					"pwnam-" + user + "-65536", "pwnam-" + user + "-1", "pwnam-lq_absent-65536",
					"pwuid-20001-65536", "grnam-" + group + "-65536", "grnam-" + group + "-1",
					"grnam-lq_absent-65536", "grgid-20002-65536", "initgroups-" + user + "-65536",
					"pwent---1", "grent---1",
				} {
					callNames[module+"-"+suffix] = true
				}
			}
			for _, call := range fixture.Calls {
				if !callNames[call.Name] {
					t.Fatalf("duplicate or unqualified reference call: %s", call.Name)
				}
				delete(callNames, call.Name)
				if len(call.Exchanges) == 0 {
					t.Fatalf("client did not reach socket: %s", call.Name)
				}
				want, isTextCall := frozenTextCallOutput(call.Name)
				switch {
				case isTextCall:
					var text string
					if err := json.Unmarshal(call.Result, &text); err != nil {
						t.Fatal(err)
					}
					if text != want {
						t.Fatalf("%s: %q, want %q", call.Name, text, want)
					}
				case call.Name == "idmap-name-sid":
					var result struct {
						Errno int `json:"errno"`
					}
					if err := json.Unmarshal(call.Result, &result); err != nil {
						t.Fatal(err)
					}
					if result.Errno != 2 {
						t.Fatal("proxy/files invented a SID or lost helper errno")
					}
				default:
					var result frozenNSSResult
					if err := json.Unmarshal(call.Result, &result); err != nil {
						t.Fatal(err)
					}
					wantStatus := 1
					if strings.HasPrefix(call.Name, "winbind-") || strings.Contains(call.Name, "lq_absent") {
						wantStatus = 0
					}
					if result.Status != wantStatus || result.Errno != 0 {
						t.Fatalf("reference result %s: %+v", call.Name, result)
					}
					if wantStatus == 1 && strings.HasSuffix(call.Name, "-1") &&
						(result.FirstStatus != -2 || result.FirstErrno != 34) {
						t.Fatalf("reference retry lost record: %s %+v", call.Name, result)
					}
					if strings.HasPrefix(call.Name, "sss-initgroups") &&
						(len(result.Groups) != 1 || result.Groups[0] != 20002) {
						t.Fatalf("initgroups lost supplementary/primary distinction: %+v", result)
					}
					switch {
					case wantStatus != 1 || strings.HasPrefix(call.Name, "sss-initgroups"):
						// Neither a passwd nor a group record.
					case strings.HasPrefix(call.Name, "sss-pw"):
						if result.Name != "lqfixture" || result.UID != 20001 || result.GID != 20001 {
							t.Fatalf("reference passwd record decoded incorrectly: %+v", result)
						}
					default:
						if result.Name != "lqextra" || result.GID != 20002 ||
							len(result.Members) != 1 || result.Members[0] != "lqfixture" {
							t.Fatalf("reference group record decoded incorrectly: %+v", result)
						}
					}
				}
				first := call.Exchanges[0]
				if first.Direction != "write" || first.Word1 != 0 && first.Word1 != 1 {
					t.Fatalf("missing official client version call sequence: %+v", first)
				}
				var sequence []int
				for _, exchange := range call.Exchanges {
					if exchange.Direction == "write" {
						sequence = append(sequence, exchange.Word1)
					}
					if exchange.Socket != "/var/lib/sss/pipes/nss" {
						if !strings.HasSuffix(exchange.Socket, "/pipe") || exchange.Frame != "" {
							t.Fatalf("unqualified identity socket: %s", exchange.Socket)
						}
						continue
					}
					frame, err := hex.DecodeString(exchange.Frame)
					if err != nil || len(frame) < 16 || int(binary.LittleEndian.Uint32(frame)) != len(frame) ||
						len(frame) != exchange.Length || int(binary.LittleEndian.Uint32(frame[4:8])) != exchange.Word1 ||
						int(binary.LittleEndian.Uint32(frame[8:12])) != exchange.Status ||
						binary.LittleEndian.Uint32(frame[12:16]) != 0 {
						t.Fatalf("invalid independent SSSD frame: %s %+v", call.Name, exchange)
					}
					if exchange.Direction == "write" {
						switch exchange.Word1 {
						case 0x12, 0x22:
							if len(frame) != 20 {
								t.Fatal("numeric ID request is not one u32")
							}
						case 0x26:
							if !bytes.Equal(frame[16:], []byte("lqfixture\x00")) {
								t.Fatal("initgroups copied stale upstream GID/count comment instead of actual client body")
							}
						}
					}
				}
				if want := frozenCallSequence(t, fixture, call.Name); !slices.Equal(sequence, want) {
					t.Fatalf("%s: client sequence %v, want %v", call.Name, sequence, want)
				}
			}
		})
	}
}

func frozenTextCallOutput(name string) (string, bool) {
	switch name {
	case "wbinfo-ping":
		return "Ping to winbindd succeeded", true
	case "wbinfo-name-sid":
		return "S-1-5-21-749-139-949-1000 SID_USER (1)", true
	case "wbinfo-sid-name":
		return "LQHOST\\lqfixture 1", true
	case "getent-passwd":
		return "lqfixture:*:20001:20001:Fixture:/home/lqfixture:/bin/sh", true
	case "getent-group":
		return "lqextra:*:20002:lqfixture", true
	default:
		return "", false
	}
}

func frozenCallSequence(t *testing.T, fixture frozenReference, name string) []int {
	t.Helper()
	commands := fixture.SSSDLayout.Commands
	var names []string
	switch name {
	case "wbinfo-ping":
		names = []string{"INTERFACE_VERSION", "PING"}
	case "wbinfo-name-sid":
		names = []string{"INTERFACE_VERSION", "INTERFACE_VERSION", "INFO", "NETBIOS_NAME", "DOMAIN_NAME", "DOMAIN_INFO", "LOOKUPNAME"}
	case "wbinfo-sid-name":
		names = []string{"INTERFACE_VERSION", "LOOKUPSID", "INTERFACE_VERSION", "INFO", "NETBIOS_NAME", "DOMAIN_NAME", "DOMAIN_INFO"}
	case "getent-passwd":
		names = []string{"GET_VERSION", "GETPWNAM"}
	case "getent-group":
		names = []string{"GET_VERSION", "GETGRNAM"}
	case "idmap-name-sid":
		names = []string{"GET_VERSION", "GETSIDBYNAME"}
	default:
		parts := strings.SplitN(name, "-", 3)
		if len(parts) != 3 {
			t.Fatalf("unqualified call: %s", name)
		}
		names = append([]string{"GET_VERSION"}, map[string][]string{
			"pwnam": {"GETPWNAM"}, "pwuid": {"GETPWUID"}, "grnam": {"GETGRNAM"}, "grgid": {"GETGRGID"},
			"initgroups": {"INITGR"}, "pwent": {"SETPWENT", "GETPWENT", "ENDPWENT"},
			"grent": {"SETGRENT", "GETGRENT", "ENDGRENT"},
		}[parts[1]]...)
		if parts[0] == "winbind" {
			names[0] = "INTERFACE_VERSION"
			if parts[1] == "initgroups" {
				names[1] = "GETGROUPS"
			}
		} else if parts[1] == "pwnam" && strings.HasSuffix(name, "-1") {
			names = append(names, "GETPWNAM")
		}
	}
	if strings.HasPrefix(name, "wbinfo-") || strings.HasPrefix(name, "winbind-") {
		commands = fixture.Layout.Commands
	}
	result := make([]int, len(names))
	for i, symbol := range names {
		value, exists := commands[symbol]
		if !exists {
			t.Fatalf("client sequence references an inactive command: %s", symbol)
		}
		result[i] = value
	}
	return result
}

func TestFrozenQueryProfilesRejectUnqualifiedEvidence(t *testing.T) {
	base := queryProfiles(t)[0]
	for _, test := range []struct {
		name   string
		change func(*frozenProfile)
	}{
		{"unknown-client-abi", func(p *frozenProfile) { p.ClientABI = "arm64" }},
		{"unknown-server-abi", func(p *frozenProfile) { p.ServerABI = "s390x" }},
		{"fixture-drift", func(p *frozenProfile) { p.SHA256 = strings.Repeat("0", 64) }},
		{"unbound-source", func(p *frozenProfile) { p.WinbindSource.HeaderSHA256 = strings.Repeat("0", 64) }},
		{"mutable-source", func(p *frozenProfile) { p.SSSDSource.Commit = "main" }},
		{"foreign-path", func(p *frozenProfile) { p.Artifact = "../other.json" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			profile := base
			test.change(&profile)
			if _, err := frozenReferenceFor(profile); err == nil {
				t.Fatal("unqualified evidence accepted")
			}
		})
	}
}
