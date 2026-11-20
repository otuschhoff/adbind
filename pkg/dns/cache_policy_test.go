package dns

import (
	"math"
	"testing"
)

func TestWireCachePolicyDefaultsAndBoundaries(t *testing.T) {
	prior := configuredWireLimits.Swap(nil)
	t.Cleanup(func() { configuredWireLimits.Store(prior) })
	cache := newWireCache(nil)
	if got := (wireLimits{entries: cache.maxEntries, bytes: cache.maxBytes}); got != (wireLimits{entries: 4096, bytes: 16 << 20}) {
		t.Fatalf("unconfigured DNS defaults changed: %+v", cache)
	}
	for _, limits := range []wireLimits{{}, {entries: 1, bytes: 4096}, {entries: 1000000, bytes: 1 << 30}, {entries: 7}, {bytes: 8192}} {
		if err := ConfigureCacheLimits(limits.entries, limits.bytes); err != nil {
			t.Fatal(err)
		}
		if limits.entries == 0 {
			limits.entries = 4096
		}
		if limits.bytes == 0 {
			limits.bytes = 16 << 20
		}
		cache := newWireCache(nil)
		if cache.maxEntries != limits.entries || cache.maxBytes != limits.bytes {
			t.Fatalf("configured DNS policy changed: %+v -> %+v", limits, cache)
		}
		before := configuredWireLimits.Load()
		for _, bad := range []wireLimits{
			{entries: -1},
			{entries: 1000001},
			{entries: math.MaxInt},
			{bytes: -1},
			{bytes: 4095},
			{bytes: 1<<30 + 1},
			{bytes: math.MaxInt},
		} {
			if err := ConfigureCacheLimits(bad.entries, bad.bytes); err == nil || configuredWireLimits.Load() != before {
				t.Fatalf("invalid DNS policy accepted or published: %+v %v", bad, err)
			}
		}
		if cache.maxEntries != limits.entries || cache.maxBytes != limits.bytes {
			t.Fatal("later configuration mutated an existing DNS cache")
		}
	}
}
