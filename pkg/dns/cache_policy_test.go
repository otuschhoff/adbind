package dns

import (
	"math"
	"testing"
)

func TestWireCachePolicyDefaultsAndBoundaries(t *testing.T) {
	t.Parallel()

	defaults := NewResolver(nil, nil, nil, &Config{})
	for _, tt := range []struct {
		name        string
		entries     int
		bytes       int
		wantEntries int
		wantBytes   int
	}{
		{name: "both default", wantEntries: 4096, wantBytes: 16 << 20},
		{name: "minimum", entries: 1, bytes: 4096, wantEntries: 1, wantBytes: 4096},
		{name: "maximum", entries: 1000000, bytes: 1 << 30, wantEntries: 1000000, wantBytes: 1 << 30},
		{name: "default bytes", entries: 7, wantEntries: 7, wantBytes: 16 << 20},
		{name: "default entries", bytes: 8192, wantEntries: 4096, wantBytes: 8192},
	} {
		t.Run(tt.name, func(t *testing.T) {
			limits, err := NewCacheLimits(tt.entries, tt.bytes)
			if err != nil {
				t.Fatal(err)
			}
			resolver := newResolverWithOSLoader(nil, ResolverOptions{CacheLimits: limits}, func() []string { return nil })
			if resolver.wire.maxEntries != tt.wantEntries || resolver.wire.maxBytes != tt.wantBytes {
				t.Fatalf("got cache bounds %d/%d, want %d/%d",
					resolver.wire.maxEntries, resolver.wire.maxBytes, tt.wantEntries, tt.wantBytes)
			}
		})
	}
	for _, bad := range []CacheLimits{
		{entries: -1},
		{entries: 1000001},
		{entries: math.MaxInt},
		{bytes: -1},
		{bytes: 4095},
		{bytes: 1<<30 + 1},
		{bytes: math.MaxInt},
	} {
		if _, err := NewCacheLimits(bad.entries, bad.bytes); err == nil {
			t.Fatalf("accepted invalid DNS cache bounds: %+v", bad)
		}
	}
	if defaults.wire.maxEntries != 4096 || defaults.wire.maxBytes != 16<<20 {
		t.Fatalf("default resolver bounds changed: %d/%d", defaults.wire.maxEntries, defaults.wire.maxBytes)
	}
	other := NewResolver(nil, nil, nil, &Config{})
	if other.wire.maxEntries != 4096 || other.wire.maxBytes != 16<<20 {
		t.Fatalf("new default resolver inherited limits: %d/%d", other.wire.maxEntries, other.wire.maxBytes)
	}
}
