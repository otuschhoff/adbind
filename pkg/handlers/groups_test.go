package handlers

import (
	"encoding/binary"
	"reflect"
	"testing"

	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestGroupPointLookupWireLayout(t *testing.T) {
	production := productionQueryHandler(t)
	legacy := NewHandler(nil, "EXAMPLE", "example.test", 33, nil)
	legacy.SetDomainObject(production.domainObj)

	for _, trial := range []struct {
		name       string
		call       func(*Handler, *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error)
		request    protocol.WinbinddRequest
		group      [520]byte
		members    string
		hasGIDTail bool
	}{
		{
			name:    "name with member",
			call:    (*Handler).handleGetGrNam,
			request: groupNameRequest("extra"),
			group:   groupWireRecord("extra", 2002, 1),
			members: "alice\x00",
		},
		{
			name:       "gid with member",
			call:       (*Handler).handleGetGrGid,
			request:    protocol.WinbinddRequest{GID: 2002},
			group:      groupWireRecord("extra", 2002, 1),
			members:    "alice\x00",
			hasGIDTail: true,
		},
		{
			name:    "name without members",
			call:    (*Handler).handleGetGrNam,
			request: groupNameRequest("primary"),
			group:   groupWireRecord("primary", 2001, 0),
			members: "\x00",
		},
	} {
		t.Run(trial.name, func(t *testing.T) {
			for _, route := range []struct {
				name     string
				handler  *Handler
				isLegacy bool
			}{
				{name: "production", handler: production},
				{name: "legacy", handler: legacy, isLegacy: true},
			} {
				t.Run(route.name, func(t *testing.T) {
					want := &protocol.WinbinddResponse{
						Result:        protocol.WINBINDD_OK,
						StructVersion: 2,
						ExtraData:     []byte(trial.members),
					}
					copy(want.Data[:], trial.group[:])
					if route.isLegacy && trial.hasGIDTail {
						copy(want.Data[3992:], "\x00\xb5\xc6\xa8\x8d\x55\x00\x00")
					}

					req := trial.request
					got, err := trial.call(route.handler, &req)
					if err != nil || !reflect.DeepEqual(got, want) {
						t.Fatalf("group lookup reply differs from wire contract: %v", err)
					}
				})
			}
		})
	}
}

func TestGroupEnumerationWireLayout(t *testing.T) {
	t.Parallel()

	groups := []*ldapclient.GroupInfo{
		{Name: "primary", GID: 2001},
		{Name: "extra", GID: 2002, Members: []string{"alice", "bob"}},
	}
	first := groupWireRecord("primary", 2001, 0)
	second := groupWireRecord("extra", 2002, 2)
	want := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     append(first[:], second[:]...),
	}
	want.Data[0] = 2

	got, err := packGroupEnumeration(groups)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("group enumeration reply differs from wire contract: %v", err)
	}
}

func groupNameRequest(name string) protocol.WinbinddRequest {
	field := make([]byte, 256)
	copy(field, name)
	return protocol.WinbinddRequest{CommandData: field}
}

func groupWireRecord(name string, gid, members uint32) [520]byte {
	var record [520]byte
	copy(record[:256], name)
	record[256] = 'x'
	binary.LittleEndian.PutUint32(record[512:516], gid)
	binary.LittleEndian.PutUint32(record[516:520], members)
	return record
}
