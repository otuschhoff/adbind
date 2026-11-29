package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"testing"
)

func TestSSSDFrozenProfiles(t *testing.T) {
	for _, profile := range SSSDProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			data, err := os.ReadFile("testdata/query_profiles/" + profile.ID() + ".json")
			if err != nil {
				t.Fatal(err)
			}
			var frozen struct {
				SSSD   string `json:"sssd"`
				ABI    string `json:"client_abi"`
				Layout struct {
					Commands map[string]uint32 `json:"commands"`
					Endian   string            `json:"endian"`
					Header   int               `json:"header_size"`
					Version  int               `json:"nss_version"`
				} `json:"sssd_layout"`
			}
			if err := json.Unmarshal(data, &frozen); err != nil {
				t.Fatal(err)
			}
			actual := map[string]uint32{}
			// Sweep the low command space independently of the lookup so that
			// both missing fixture commands and extra accepted commands fail.
			for raw := range uint32(1 << 16) {
				if name, ok := profile.Command(raw); ok {
					actual[name] = raw
				}
			}
			if !reflect.DeepEqual(actual, frozen.Layout.Commands) || frozen.SSSD != profile.Version() ||
				frozen.Layout.Endian != "little" || frozen.Layout.Header != SSSDHeaderSize ||
				frozen.Layout.Version != SSSDNSSVersion || frozen.ABI != profile.ClientABI() {
				t.Fatalf("profile differs from frozen source: %+v", frozen)
			}
		})
	}
	if _, err := SSSDProfileByID("auto"); err == nil {
		t.Fatal("unknown profile accepted")
	}
}

func TestSSSDFraming(t *testing.T) {
	profile, _ := SSSDProfileByID("debian12-amd64")
	packet, err := MarshalSSSDResponse(1, 0, []byte{1, 0, 0, 0})
	if err != nil {
		t.Fatal(err)
	}
	reader := bytes.NewReader(append(append([]byte{}, packet...), packet...))
	for range 2 {
		request, requestErr := profile.ReadRequest(reader)
		if requestErr != nil || request.Command != 1 || !bytes.Equal(request.Body, []byte{1, 0, 0, 0}) {
			t.Fatalf("coalesced request: %v %v", request, requestErr)
		}
		body := request.Body
		request.Clear()
		if !bytes.Equal(body, make([]byte, len(body))) {
			t.Fatal("body not cleared")
		}
	}
	for n := 0; n < len(packet); n++ {
		t.Run(fmt.Sprint("truncated-", n), func(t *testing.T) {
			if _, readErr := profile.ReadRequest(bytes.NewReader(packet[:n])); readErr == nil {
				t.Fatal("truncated packet accepted")
			}
		})
	}
	for _, length := range []uint32{0, 15, SSSDMaxPacket + 1, ^uint32(0)} {
		header := make([]byte, SSSDHeaderSize)
		binary.LittleEndian.PutUint32(header, length)
		if _, readErr := profile.ReadRequest(bytes.NewReader(header)); readErr == nil {
			t.Fatal("invalid length accepted")
		}
	}
	for _, offset := range []int{8, 12} {
		bad := append([]byte{}, packet...)
		bad[offset] = 1
		if _, reservedErr := profile.ReadRequest(bytes.NewReader(bad)); reservedErr == nil {
			t.Fatal("unknown reserved field accepted")
		}
	}
	if _, profileErr := (SSSDProfile{}).ReadRequest(bytes.NewReader(packet)); profileErr == nil {
		t.Fatal("zero profile accepted")
	}
	if _, marshalErr := MarshalSSSDResponse(17, 5, []byte{1}); marshalErr == nil {
		t.Fatal("error body accepted")
	}
	if _, sizeErr := MarshalSSSDResponse(17, 0, make([]byte, SSSDMaxPacket)); sizeErr == nil {
		t.Fatal("oversized response accepted")
	}
	request, err := profile.ReadRequest(&oneByteReader{reader: bytes.NewReader(packet)})
	if err != nil || request.Command != 1 {
		t.Fatalf("fragmented request: %v", err)
	}
}

func FuzzSSSDFraming(f *testing.F) {
	packet, _ := MarshalSSSDResponse(1, 0, []byte{1, 0, 0, 0})
	f.Add(packet)
	f.Add([]byte{})
	profile, _ := SSSDProfileByID("debian12-amd64")
	f.Fuzz(func(t *testing.T, data []byte) {
		request, err := profile.ReadRequest(bytes.NewReader(data))
		if err == nil {
			if len(request.Body) > SSSDMaxPacket-SSSDHeaderSize {
				t.Fatal("unbounded body")
			}
			request.Clear()
		}
	})
}
