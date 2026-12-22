package handlers

import (
	"bytes"
	"encoding/binary"
	"sync"
	"time"

	"github.com/otuschhoff/adbind/pkg/protocol"
)

const (
	legacyListCacheTTL       = 30 * time.Second
	maxListCachePayloadBytes = 8 << 20
)

type listReplyCache struct {
	mu        sync.Mutex
	ttl       time.Duration
	expiresAt time.Time
	payload   []byte
	count     uint32
}

func (c *listReplyCache) get() (*protocol.WinbinddResponse, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.ttl <= 0 {
		return nil, false
	}
	if c.expiresAt.IsZero() || time.Now().After(c.expiresAt) {
		c.payload = nil
		c.count = 0
		c.expiresAt = time.Time{}
		return nil, false
	}
	if len(c.payload) == 0 {
		return nil, false
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WinbindResultOK,
		StructVersion: protocol.WinbindResponseStructVersion,
		ExtraData:     bytes.Clone(c.payload),
	}
	binary.LittleEndian.PutUint32(resp.Data[:4], c.count)
	return resp, true
}

func (c *listReplyCache) set(payload []byte, count uint32) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.ttl <= 0 {
		return
	}
	if len(payload) == 0 || len(payload) > maxListCachePayloadBytes {
		c.payload = nil
		c.count = 0
		c.expiresAt = time.Time{}
		return
	}
	c.payload = bytes.Clone(payload)
	c.count = count
	c.expiresAt = time.Now().Add(c.ttl)
}
