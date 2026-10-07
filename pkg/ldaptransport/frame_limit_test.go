package ldaptransport

import (
	"bytes"
	"testing"
)

func TestProxyEnvelopeExactAllocationThreshold(t *testing.T) {
	exact := append([]byte{0x30, 0x84, 0, 15, 255, 250}, make([]byte, ProxyFrameLimit-6)...)
	frame, _, err := readLDAPEnvelope(bytes.NewReader(exact), ProxyFrameLimit)
	if err != nil || len(frame) != ProxyFrameLimit {
		t.Fatal("exact frame cap rejected", len(frame), err)
	}
	excessive := []byte{0x30, 0x84, 0, 15, 255, 251}
	if _, _, err := readLDAPEnvelope(bytes.NewReader(excessive), ProxyFrameLimit); err == nil {
		t.Fatal("one-byte oversize allocation was not rejected before body read")
	}
}
