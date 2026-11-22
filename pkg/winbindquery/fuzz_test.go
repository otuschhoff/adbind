package winbindquery

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/otuschhoff/adbind/internal/querytest"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func FuzzNativeSIDBatch(f *testing.F) {
	for _, command := range []string{"XIDS_TO_SIDS", "SIDS_TO_XIDS", "LOOKUPRIDS", "LOOKUPSIDS"} {
		f.Add(command, []byte(fixtureSID), []byte("U20001\nG21002\n\x00"))
		f.Add(command, []byte(fixtureSID), []byte(fixtureSID+"-1000\n"+fixtureSID+"-9999\n\x00"))
		f.Add(command, []byte(fixtureSID), []byte("1000\n9999\n2001\n\x00"))
	}
	f.Fuzz(func(t *testing.T, command string, data, extra []byte) {
		switch command {
		case "XIDS_TO_SIDS", "SIDS_TO_XIDS", "LOOKUPRIDS", "LOOKUPSIDS":
		default:
			return
		}
		responder, _ := mustResponder(t, "debian12-amd64")
		request := fixtureRequest(t, responder.profile, command, "", 0)
		copy(request.Data, data)
		request.Extra = extra
		response, err := responder.Respond(t.Context(), request)
		if len(response) < protocol.NativeWinbindResponseSize ||
			len(response) > protocol.NativeWinbindResponseSize+protocol.NativeWinbindMaxExtra ||
			binary.LittleEndian.Uint32(response) != querytest.WireSize32(t, len(response), 0) {
			t.Fatal("native SID batch escaped response bounds")
		}
		if err != nil && (len(response) != protocol.NativeWinbindResponseSize ||
			!bytes.Equal(response[4:], make([]byte, protocol.NativeWinbindResponseSize-4))) {
			t.Fatal("failed native SID batch exposed partial results")
		}
	})
}

func FuzzNativeControllerMetadata(f *testing.F) {
	data := make([]byte, protocol.NativeWinbindRequestData)
	copy(data, "example.test")
	binary.LittleEndian.PutUint32(data[768:], dsDirectoryRequired)
	f.Add(uint8(0), uint32(0), data)
	f.Add(uint8(7), uint32(dsDirectoryRequired), []byte("example.test"))
	f.Add(uint8(3), uint32(1), []byte{0xff})
	f.Fuzz(func(t *testing.T, index uint8, flags uint32, data []byte) {
		profiles := protocol.NativeWinbindProfiles()
		profile := profiles[int(index)%len(profiles)]
		responder, _ := mustResponder(t, profile.ID())
		request := fixtureRequest(t, profile, "DSGETDCNAME", "", 0)
		copy(request.Data, data)
		request.Flags = flags
		response, err := responder.Respond(t.Context(), request)
		if len(response) != protocol.NativeWinbindResponseSize ||
			binary.LittleEndian.Uint32(response) != querytest.WireSize32(t, len(response), 0) ||
			!bytes.Equal(response[4000:], make([]byte, 8)) {
			t.Fatal("native metadata escaped fixed response/pointer bounds")
		}
		if err != nil && !bytes.Equal(response[4:], make([]byte, protocol.NativeWinbindResponseSize-4)) {
			t.Fatal("failed native metadata exposed partial facts")
		}
	})
}
