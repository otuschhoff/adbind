package winbindquery

import (
	"bytes"
	"encoding/binary"
	"testing"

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
			binary.LittleEndian.Uint32(response) != uint32(len(response)) {
			t.Fatal("native SID batch escaped response bounds")
		}
		if err != nil && (len(response) != protocol.NativeWinbindResponseSize ||
			!bytes.Equal(response[4:], make([]byte, protocol.NativeWinbindResponseSize-4))) {
			t.Fatal("failed native SID batch exposed partial results")
		}
	})
}
