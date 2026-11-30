package handlers

import (
	"encoding/binary"
	"reflect"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestPasswdReplyWireLayout(t *testing.T) {
	production := productionQueryHandler(t)
	legacy := NewHandler(nil, nil, "EXAMPLE", "example.test", 33, nil)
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
		{name: "uid", call: (*Handler).handleGetPwUID, req: protocol.WinbinddRequest{UID: 1001}, marker: 'x'},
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
			want := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: 2}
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

func TestPasswdEnumerationWireLayout(t *testing.T) {
	t.Parallel()

	t.Run("empty snapshot", func(t *testing.T) {
		t.Parallel()
		want := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: 2}
		got, err := packUserEnumeration(nil)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("empty passwd enumeration differs from wire contract: %v", err)
		}
	})

	t.Run("adjacent records", func(t *testing.T) {
		t.Parallel()
		users := []*ldapclient.UserInfo{
			{
				Username:      strings.Repeat("a", 256) + "discard",
				UID:           0x81234567,
				GID:           0x89abcdef,
				Gecos:         "A\x00B",
				HomeDirectory: strings.Repeat("h", 255),
				Shell:         strings.Repeat("s", 256),
			},
			{Username: "bob", UID: 42, GID: 0x89abcdef, Shell: "/bin/sh"},
		}
		want := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: 2}
		want.Data[0] = 2
		want.ExtraData = make([]byte, 2*1288)
		first, second := want.ExtraData[:1288], want.ExtraData[1288:]
		copy(first[:256], strings.Repeat("a", 256))
		first[256] = 'x'
		copy(first[512:520], "\x67\x45\x23\x81\xef\xcd\xab\x89")
		copy(first[520:776], "A\x00B")
		copy(first[776:1032], strings.Repeat("h", 255))
		copy(first[1032:], strings.Repeat("s", 256))
		copy(second[:256], "bob")
		second[256] = 'x'
		copy(second[512:520], "\x2a\x00\x00\x00\xef\xcd\xab\x89")
		copy(second[1032:], "/bin/sh")

		got, err := packUserEnumeration(users)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("multi-record passwd enumeration differs from wire contract: %v", err)
		}
	})
}
