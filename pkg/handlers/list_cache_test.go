package handlers

import (
	"reflect"
	"testing"
	"testing/synctest"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

func TestLegacyListCacheParity(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		h := newTestHandler("TESTDOMAIN", "testdomain.local")
		input := []byte("alice")
		h.listUsersCacheSet(input, 1)
		input[0] = 'X'
		if resp, ok := h.listGroupsCacheGet(); ok || resp != nil {
			t.Fatal("user payload leaked into group cache")
		}
		time.Sleep(time.Second)
		h.listGroupsCacheSet([]byte("devs,ops"), 2)

		assertListCacheReply(t, h.listUsersCacheGet, "alice", 1)
		assertListCacheReply(t, h.listGroupsCacheGet, "devs,ops", 2)
		time.Sleep(29 * time.Second)
		assertListCacheReply(t, h.listUsersCacheGet, "alice", 1)
		time.Sleep(time.Nanosecond)
		if resp, ok := h.listUsersCacheGet(); ok || resp != nil {
			t.Fatal("user cache hit beyond the 30-second TTL")
		}
		assertListCacheReply(t, h.listGroupsCacheGet, "devs,ops", 2)
		h.listGroupsCacheSet([]byte{}, 0)
		if resp, ok := h.listGroupsCacheGet(); ok || resp != nil {
			t.Fatal("empty list should replace the previous entry without becoming a hit")
		}
		h.listGroupsCacheSet(make([]byte, maxListCachePayloadBytes+1), 1)
		if resp, ok := h.listGroupsCacheGet(); ok || resp != nil {
			t.Fatal("oversized list payload should not be cached")
		}
	})
}

func assertListCacheReply(
	t *testing.T,
	get func() (*protocol.WinbinddResponse, bool),
	payload string,
	count byte,
) {
	t.Helper()
	want := &protocol.WinbinddResponse{Result: protocol.WinbindResultOK, StructVersion: 2, ExtraData: []byte(payload)}
	want.Data[0] = count
	got, ok := get()
	if !ok || got == nil || !reflect.DeepEqual(got, want) {
		t.Fatal("cached list response did not match the complete expected response")
	}
	got.ExtraData[0] = 'X'
	got.Data[0] = 0xff
	if again, ok := get(); !ok || !reflect.DeepEqual(again, want) {
		t.Fatal("mutating the returned response changed the cached response")
	}
}
