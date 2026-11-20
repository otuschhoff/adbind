//go:build linux

package protocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type nativeClientInventory struct {
	Tuples []struct {
		ID      string `json:"id"`
		ImageID string `json:"image_id"`
		Probes  map[string]struct {
			HostPath string `json:"host_path"`
			SHA256   string `json:"sha256"`
		} `json:"probes"`
		Binaries map[string]struct {
			Path     string `json:"path"`
			SHA256   string `json:"sha256"`
			ELFClass int    `json:"elf_class"`
		} `json:"binaries"`
	} `json:"tuples"`
}

func TestNativeWinbindStockFramingMatrix(t *testing.T) {
	path := os.Getenv("ADBIND_NATIVE_CLIENT_INVENTORY")
	if path == "" {
		t.Skip("requires restored hash-pinned, isolated stock-client inventory")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var inventory nativeClientInventory
	if err := json.Unmarshal(content, &inventory); err != nil {
		t.Fatal(err)
	}
	profiles := queryProfiles(t)
	if len(inventory.Tuples) != len(profiles) {
		t.Fatal("stock-client inventory must cover every frozen tuple")
	}
	binaryPath := filepath.Join(t.TempDir(), "native-framing.test")
	build := exec.CommandContext(t.Context(), "go", "test", "-c", "-o", binaryPath, ".")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build isolated codec helper: %v: %s", err, output)
	}
	for _, profile := range profiles {
		t.Run(profile.ID, func(t *testing.T) {
			found := -1
			for index, tuple := range inventory.Tuples {
				if tuple.ID == profile.ID {
					if found >= 0 {
						t.Fatal("duplicate client inventory tuple")
					}
					found = index
				}
			}
			if found < 0 {
				t.Fatal("missing frozen stock-client tuple")
			}
			tuple := inventory.Tuples[found]
			if !strings.HasPrefix(tuple.ImageID, "sha256:") || !validDigest(strings.TrimPrefix(tuple.ImageID, "sha256:"), 32) {
				t.Fatal("client container must use an immutable image ID")
			}
			probe := tuple.Probes["nss-client"]
			probeContent, err := os.ReadFile(probe.HostPath)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(probeContent)
			if !filepath.IsAbs(probe.HostPath) || hex.EncodeToString(digest[:]) != probe.SHA256 {
				t.Fatal("stock NSS probe does not match its immutable receipt")
			}
			frozenPath, err := filepath.Abs(filepath.Join(queryProfileRoot, profile.Artifact))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			command := exec.CommandContext(ctx, "sudo", "-n", "docker", "run", "--rm", "--network", "none",
				"--env", "ADBIND_NATIVE_FRAMING_CONTAINER="+profile.ID,
				"--mount", "type=bind,src="+binaryPath+",dst=/candidate,readonly",
				"--mount", "type=bind,src="+filepath.Dir(probe.HostPath)+",dst=/lq03,readonly",
				"--mount", "type=bind,src="+path+",dst=/inventory.json,readonly",
				"--mount", "type=bind,src="+frozenPath+",dst=/frozen.json,readonly",
				tuple.ImageID, "/candidate", "-test.run", "^TestNativeWinbindStockFramingContainer$", "-test.v", "-test.timeout=15s")
			output, err := command.CombinedOutput()
			t.Logf("immutable image=%s\n%s", tuple.ImageID, output)
			if err != nil {
				t.Fatalf("official client framing failed: %v", err)
			}
		})
	}
}

// This helper is invoked only inside an explicitly provisioned, network-none
// disposable client container. It does not install or start a reference daemon.
func TestNativeWinbindStockFramingContainer(t *testing.T) {
	id := os.Getenv("ADBIND_NATIVE_FRAMING_CONTAINER")
	if id == "" {
		t.Skip("isolated stock-client container helper")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("stock framing helper must not bind host service paths")
	}
	profile, err := NativeWinbindProfileByID(id)
	if err != nil {
		t.Fatal(err)
	}
	verifyNativeClientBinaries(t, id)
	path := "/run/samba/winbindd/pipe"
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	var workers sync.WaitGroup
	var versions, pings, lookups atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				if !errors.Is(err, net.ErrClosed) {
					t.Error(err)
				}
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Error(err)
					return
				}
				for {
					request, err := profile.ReadRequest(conn)
					if err != nil {
						if !errors.Is(err, io.EOF) {
							t.Error(err)
						}
						return
					}
					name, known := profile.Command(request.Command)
					request.Clear()
					ok := false
					var data []byte
					switch name {
					case "INTERFACE_VERSION":
						versions.Add(1)
						ok, data = true, make([]byte, 4)
						binary.LittleEndian.PutUint32(data, uint32(profile.InterfaceVersion()))
					case "PING":
						pings.Add(1)
						ok = true
					case "INFO":
						ok, data = true, make([]byte, 257)
						data[0] = '\\'
						copy(data[1:], "adbind")
					case "GETPWNAM":
						lookups.Add(1)
					}
					t.Logf("stock %s command=%s known=%v", id, name, known)
					response, err := MarshalNativeWinbindResponse(ok, data, nil)
					if err != nil {
						t.Error(err)
						return
					}
					if _, err := io.Copy(conn, bytes.NewReader(response)); err != nil {
						t.Error(err)
						return
					}
				}
			}()
		}
	}()
	defer func() {
		if err := listener.Close(); err != nil {
			t.Error(err)
		}
		<-done
		workers.Wait()
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/bin/wbinfo", "--ping").CombinedOutput()
	if err != nil || !strings.Contains(string(output), "Ping to winbindd succeeded") {
		t.Fatalf("stock wbinfo rejected native framing: %v: %s", err, output)
	}
	if versions.Load() == 0 || pings.Load() == 0 {
		t.Fatalf("stock client did not exercise version and ping: %d/%d", versions.Load(), pings.Load())
	}
	output, err = exec.CommandContext(ctx, "/lq03/nss-client", "winbind", "pwnam", "lq_absent", "65536").CombinedOutput()
	var result frozenNSSResult
	if err != nil || json.Unmarshal(output, &result) != nil || result.Status != 0 || lookups.Load() == 0 {
		t.Fatalf("official NSS rejected native error framing: %v: %s", err, output)
	}
}

func verifyNativeClientBinaries(t *testing.T, id string) {
	t.Helper()
	content, err := os.ReadFile("/inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var inventory nativeClientInventory
	if err := json.Unmarshal(content, &inventory); err != nil {
		t.Fatal(err)
	}
	content, err = os.ReadFile("/frozen.json")
	if err != nil {
		t.Fatal(err)
	}
	var frozen frozenReference
	if err := json.Unmarshal(content, &frozen); err != nil {
		t.Fatal(err)
	}
	for _, tuple := range inventory.Tuples {
		if tuple.ID != id {
			continue
		}
		for _, name := range []string{"wbinfo", "nss_winbind", "libc", "libwbclient"} {
			entry, ok := tuple.Binaries[name]
			if !ok {
				t.Fatalf("missing official binary receipt: %s", name)
			}
			content, err := os.ReadFile(entry.Path)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(content)
			if hex.EncodeToString(digest[:]) != entry.SHA256 || len(content) < 5 ||
				string(content[:4]) != "\x7fELF" || int(content[4]) != entry.ELFClass {
				t.Fatalf("stock binary differs from immutable receipt: %s", name)
			}
			if prior, ok := frozen.Binaries[name]; ok &&
				(prior.SHA256 != entry.SHA256 || prior.ELFClass != entry.ELFClass || prior.Path != entry.Path) {
				t.Fatalf("official binary differs from LQ00 frozen tuple: %s", name)
			}
		}
		return
	}
	t.Fatal("client profile not present in inventory")
}
