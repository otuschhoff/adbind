package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"testing"
)

func fixtureUint32(t testing.TB, value int) uint32 {
	t.Helper()
	if value < 0 || uint64(value) > math.MaxUint32 {
		t.Fatalf("fixture value %d exceeds uint32", value)
		return 0
	}
	return uint32(value)
}

func nativeRequestBytes(t testing.TB, p NativeWinbindProfile, command uint32, extra []byte) []byte {
	t.Helper()
	packet := make([]byte, p.RequestSize()+len(extra))
	binary.LittleEndian.PutUint32(packet, fixtureUint32(t, p.RequestSize()))
	binary.LittleEndian.PutUint32(packet[4:], command)
	binary.LittleEndian.PutUint32(packet[p.ExtraLenOffset():], fixtureUint32(t, len(extra)))
	copy(packet[p.RequestSize():], extra)
	return packet
}

func TestNativeWinbindFrozenRegistry(t *testing.T) {
	catalog := queryProfiles(t)
	if len(catalog) != len(NativeWinbindProfiles()) {
		t.Fatal("native registry does not match frozen tuples")
	}
	for _, entry := range catalog {
		t.Run(entry.ID, func(t *testing.T) {
			reference, err := frozenReferenceFor(entry)
			if err != nil {
				t.Fatal(err)
			}
			profile, err := NativeWinbindProfileByID(entry.ID)
			if err != nil {
				t.Fatal(err)
			}
			layout := reference.Layout
			if profile.InterfaceVersion() != layout.Interface ||
				profile.ClientABI() != entry.ClientABI ||
				profile.RequestSize() != layout.Sizes["struct winbindd_request"] ||
				profile.DataOffset() != layout.Offsets["struct winbindd_request.data"] ||
				profile.ExtraLenOffset() != layout.Offsets["struct winbindd_request.extra_len"] ||
				NativeWinbindResponseSize != layout.Sizes["struct winbindd_response"] ||
				NativeWinbindMaxExtra != layout.MaxExtra || layout.Endian != "little" {
				t.Fatalf("profile differs from independently measured ABI: %+v", profile)
			}
			for name, raw := range layout.Commands {
				if name == "NUM_CMDS" {
					if _, ok := profile.Command(fixtureUint32(t, raw)); ok {
						t.Fatal("accepted enum sentinel as a command")
					}
					continue
				}
				actual, ok := profile.Command(fixtureUint32(t, raw))
				if !ok || actual != name {
					t.Fatalf("command %d: %q, %v; want %s", raw, actual, ok, name)
				}
			}
			packet, err := hex.DecodeString(layout.VersionPacket)
			if err != nil {
				t.Fatal(err)
			}
			request, err := profile.ReadRequest(bytes.NewReader(packet))
			if err != nil {
				t.Fatal(err)
			}
			defer request.Clear()
			if request.Command != 0 || len(request.Data) != NativeWinbindRequestData || len(request.Extra) != 0 {
				t.Fatalf("incorrect official version request: %+v", request)
			}
		})
	}
	for _, id := range []string{"", "32", "samba", "debian12", "DEBIAN12-amd64", "adbind-existing"} {
		if _, err := NativeWinbindProfileByID(id); err == nil {
			t.Fatalf("accepted ambiguous/unfrozen profile %q", id)
		}
	}
	profiles := NativeWinbindProfiles()
	profiles[0] = NativeWinbindProfile{}
	if NativeWinbindProfiles()[0].ID() == "" {
		t.Fatal("caller mutated registry")
	}
}

func TestNativeWinbindFraming(t *testing.T) {
	for _, profile := range NativeWinbindProfiles() {
		t.Run(profile.ID(), func(t *testing.T) {
			first := nativeRequestBytes(t, profile, 0, []byte("one\x00"))
			second := nativeRequestBytes(t, profile, 1, nil)
			binary.LittleEndian.PutUint32(first[12:], 12345)
			copy(first[24:280], "EXAMPLE")
			copy(first[280:312], "public-client")
			// Client pointer slots are opaque bytes, never local addresses.
			for i := profile.ExtraLenOffset() - 8; i < profile.ExtraLenOffset(); i++ {
				first[i] = 0xff
			}
			stream := bytes.NewReader(append(first, second...))
			for i, command := range []uint32{0, 1} {
				request, err := profile.ReadRequest(&oneByteReader{reader: stream})
				if err != nil {
					t.Fatal(err)
				}
				if request.Command != command {
					t.Fatalf("coalesced request %d: command %d", i, request.Command)
				}
				if i == 0 && (request.PID != 12345 || request.Domain != "EXAMPLE" ||
					request.ClientName != "public-client" || string(request.Extra) != "one\x00") {
					t.Fatalf("incorrect fragmented request: %+v", request)
				}
				data, extra := request.Data, request.Extra
				request.Clear()
				if !allZero(data) || !allZero(extra) || request.Data != nil {
					t.Fatal("request retained packet contents")
				}
			}
			if _, err := profile.ReadRequest(stream); !errors.Is(err, io.EOF) {
				t.Fatalf("clean EOF: %v", err)
			}
			for _, mutate := range []func([]byte){
				func(b []byte) { binary.LittleEndian.PutUint32(b, 2096) },
				func(b []byte) { binary.LittleEndian.PutUint32(b, math.MaxUint32) },
				func(b []byte) { binary.LittleEndian.PutUint32(b[profile.ExtraLenOffset():], NativeWinbindMaxExtra+1) },
				func(b []byte) { b[profile.ExtraLenOffset()+4] = 1 },
				func(b []byte) { copy(b[24:280], bytes.Repeat([]byte{'x'}, 256)) },
				func(b []byte) { b[280] = 0xff },
			} {
				packet := nativeRequestBytes(t, profile, 0, nil)
				mutate(packet)
				if _, err := profile.ReadRequest(bytes.NewReader(packet)); err == nil {
					t.Fatal("accepted malformed native frame")
				}
			}
			packet := nativeRequestBytes(t, profile, 0, []byte("extra"))
			for _, end := range []int{1, 3, 4, profile.RequestSize() - 1, len(packet) - 1} {
				if _, err := profile.ReadRequest(bytes.NewReader(packet[:end])); err == nil {
					t.Fatalf("accepted truncated frame at %d", end)
				}
			}
			oversized := nativeRequestBytes(t, profile, 0, bytes.Repeat([]byte{1}, NativeWinbindMaxExtra))
			request, err := profile.ReadRequest(bytes.NewReader(oversized))
			if err != nil || len(request.Extra) != NativeWinbindMaxExtra {
				t.Fatalf("exact profile limit refused: %v", err)
			}
			request.Clear()
		})
	}
	if _, err := (NativeWinbindProfile{}).ReadRequest(bytes.NewReader(nil)); err == nil {
		t.Fatal("accepted zero profile")
	}
}

type oneByteReader struct{ reader io.Reader }

func (r *oneByteReader) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.reader.Read(p)
}

func allZero(data []byte) bool {
	for _, value := range data {
		if value != 0 {
			return false
		}
	}
	return true
}

func TestNativeWinbindResponses(t *testing.T) {
	for _, size := range []int{0, 1, NativeWinbindMaxExtra} {
		extra := bytes.Repeat([]byte{'e'}, size)
		response, err := MarshalNativeWinbindResponse(true, []byte{9, 8, 7}, extra)
		if err != nil {
			t.Fatal(err)
		}
		if binary.LittleEndian.Uint32(response) != fixtureUint32(t, NativeWinbindResponseSize+size) ||
			binary.LittleEndian.Uint32(response[4:]) != 2 ||
			!bytes.Equal(response[8:11], []byte{9, 8, 7}) ||
			!allZero(response[11:NativeWinbindResponseSize]) ||
			!bytes.Equal(response[NativeWinbindResponseSize:], extra) {
			t.Fatal("native response has incorrect length/data/padding/pointer/tail")
		}
	}
	response, err := MarshalNativeWinbindResponse(false, nil, nil)
	if err != nil || len(response) != NativeWinbindResponseSize || !allZero(response[4:]) {
		t.Fatalf("error response is not zeroed: %v", err)
	}
	for _, test := range []struct {
		ok          bool
		data, extra []byte
	}{
		{false, []byte{1}, nil},
		{false, nil, []byte{1}},
		{true, make([]byte, NativeWinbindResponseData+1), nil},
		{true, nil, make([]byte, NativeWinbindMaxExtra+1)},
	} {
		if _, err := MarshalNativeWinbindResponse(test.ok, test.data, test.extra); err == nil {
			t.Fatal("accepted invalid native response")
		}
	}
}

func FuzzNativeWinbindRequest(f *testing.F) {
	for _, profile := range NativeWinbindProfiles() {
		f.Add(profile.ID(), nativeRequestBytes(f, profile, 0, nil))
		f.Add(profile.ID(), nativeRequestBytes(f, profile, math.MaxUint32, []byte("S-1-5-21-5-7-6-1000\n\x00")))
	}
	f.Fuzz(func(t *testing.T, id string, packet []byte) {
		profile, err := NativeWinbindProfileByID(id)
		if err != nil {
			return
		}
		request, err := profile.ReadRequest(bytes.NewReader(packet))
		if err == nil {
			defer request.Clear()
			if len(request.Data) != NativeWinbindRequestData || len(request.Extra) > NativeWinbindMaxExtra {
				t.Fatal("native request escaped bounds")
			}
		}
	})
}
