package domain

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestWatchedDNDefaultMatchesConfigurationAndRetainsCap(t *testing.T) {
	profile := config.LinuxWinbindProfile
	if runtime.GOOS == "windows" {
		profile = config.WindowsProxyProfile
	}
	cfg, err := config.ParseOfflineConfigPlan(nil, []byte("runtime: {profile: "+profile+"}\ndomain: {dns_domain: example.test}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CacheLimits.WatchedDNLimit != 4096 {
		t.Fatalf("watched-DN default changed: %d", cfg.CacheLimits.WatchedDNLimit)
	}
	for _, explicit := range []int{0, -1, 2, cfg.CacheLimits.WatchedDNLimit} {
		t.Run(fmt.Sprint(explicit), func(t *testing.T) {
			domain := &Domain{domainState: &domainState{
				cfg: Config{WatchedDNLimit: explicit}, watchedDN: make(map[string]struct{}),
			}}
			limit := explicit
			if limit <= 0 {
				limit = cfg.CacheLimits.WatchedDNLimit
			}
			domain.watchDN(" ")
			for i := range limit + 2 {
				domain.watchDN(fmt.Sprintf("CN=%d,DC=example,DC=test", i))
				if got := len(domain.watchedDN); got != min(i+1, limit) {
					t.Fatalf("watch cap changed: %d want %d", got, min(i+1, limit))
				}
			}
			last := fmt.Sprintf("cn=%d,dc=example,dc=test", limit+1)
			if _, found := domain.watchedDN[last]; !found {
				t.Fatal("bounded watch insertion lost the newest DN")
			}
		})
	}
}
