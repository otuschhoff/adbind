package handlers

import (
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestPasswdReplyWireLayout(t *testing.T) {
	production := productionQueryHandler(t)
	legacy := NewHandler(nil, "EXAMPLE", "example.test", 33, nil)
	legacy.SetDomainObject(production.domainObj)
	user, err := production.getUserByName("alice")
	if err != nil || user == nil {
		t.Fatalf("lookup fixture user: %v", err)
	}

	name := make([]byte, 256)
	copy(name, "alice")
	sid := make([]byte, 256)
	copy(sid, "S-1-5-21-5-7-6-1001")
	for _, trial := range []struct {
		name        string
		call        func(*Handler, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
		req         protocol.WinbinddRequest
		marker      byte
		enumeration bool
	}{
		{name: "name", call: (*Handler).handleGetPwNam, req: protocol.WinbinddRequest{CommandData: name}, marker: 'x'},
		{name: "uid", call: (*Handler).handleGetPwUid, req: protocol.WinbinddRequest{UID: 1001}, marker: 'x'},
		{name: "sid", call: (*Handler).handleGetPwSid, req: protocol.WinbinddRequest{CommandData: sid}, marker: '*'},
		{name: "enumeration", call: (*Handler).handleGetPwEnt, marker: 'x', enumeration: true},
	} {
		t.Run(trial.name, func(t *testing.T) {
			var record [1288]byte
			copy(record[:256], "alice")
			record[256] = trial.marker
			binary.LittleEndian.PutUint32(record[512:516], 1001)
			binary.LittleEndian.PutUint32(record[516:520], 2001)
			copy(record[520:776], user.Gecos)
			copy(record[776:1032], user.HomeDirectory)
			copy(record[1032:], user.Shell)
			want := &protocol.WinbinddResponse{Result: protocol.WINBINDD_OK, StructVersion: 2}
			if trial.enumeration {
				want.Data[0] = 1
				want.ExtraData = record[:]
			} else {
				copy(want.Data[:], record[:])
			}

			for _, handler := range []struct {
				name string
				h    *Handler
			}{{name: "production", h: production}, {name: "legacy", h: legacy}} {
				req := trial.req
				got, err := trial.call(handler.h, &req)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("%s passwd reply differs from wire contract: %v", handler.name, err)
				}
			}
		})
	}
}
