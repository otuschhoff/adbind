package krb5

import (
	"slices"
	"testing"

	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
)

func TestEnsureRealmKDCs(t *testing.T) {
	t.Parallel()
	cfg := &krbconfig.Config{Realms: []krbconfig.Realm{
		{Realm: "example.test", KDC: []string{"first:88", "second:88"}},
		{Realm: "OTHER.TEST", KDC: []string{"other:88"}},
	}}
	replacement := []string{"replacement:88"}
	ensureRealmKDCs(cfg, "EXAMPLE.TEST", replacement)
	replacement[0] = "changed:88"
	if len(cfg.Realms) != 2 ||
		!slices.Equal(cfg.Realms[0].KDC, []string{"replacement:88"}) ||
		!slices.Equal(cfg.Realms[1].KDC, []string{"other:88"}) {
		t.Fatalf("replacement changed unrelated routes or retained input: %v", cfg.Realms)
	}
}
