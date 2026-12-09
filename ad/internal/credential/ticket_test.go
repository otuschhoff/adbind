package credential

import (
	"slices"
	"testing"

	krbconfig "github.com/otuschhoff/gokrb5/v9/config"
)

func TestEnsureRealmKDCs(t *testing.T) {
	t.Parallel()
	cfg := &krbconfig.Config{Realms: []krbconfig.Realm{
		{Realm: "example.test", KDC: []string{"first:88", "second:88"}},
		{Realm: "OTHER.TEST", KDC: []string{"other:88"}},
	}}
	EnsureRealmKDCs(cfg, "EXAMPLE.TEST", []string{"second:88", "third:88", "third:88"}, false)
	if !slices.Equal(cfg.Realms[0].KDC, []string{"first:88", "second:88", "third:88"}) {
		t.Fatalf("extended KDCs: %v", cfg.Realms[0].KDC)
	}
	replacement := []string{"replacement:88"}
	EnsureRealmKDCs(cfg, "example.test", replacement, true)
	replacement[0] = "changed:88"
	if len(cfg.Realms) != 2 ||
		!slices.Equal(cfg.Realms[0].KDC, []string{"replacement:88"}) ||
		!slices.Equal(cfg.Realms[1].KDC, []string{"other:88"}) {
		t.Fatalf("replacement changed unrelated routes or retained input: %v", cfg.Realms)
	}
}
