//go:build linux

package automount

import "testing"

func FuzzLifecycleEffectiveProperties(f *testing.F) {
	f.Add("inactive", "loaded", "[Mount]\nWhere=/srv/team\nTimeoutSec=0s\n")
	f.Add("active", "not-found", "")
	f.Add("failed", "loaded", "[Automount]\nWhere=/srv/team\nTimeoutIdleSec=123us\n")
	f.Fuzz(func(_ *testing.T, active, load, body string) {
		if len(active)+len(load)+len(body) > MaxValueBytes {
			return
		}
		u := UnitObservation{Name: "srv-team.mount", LoadState: load, ActiveState: active, Where: "/srv/team", FragmentPath: UnitDirectory + "/srv-team.mount"}
		_, _ = observeMap([]UnitObservation{u}, []string{u.Name})
		_ = effectiveMatches(u, UnitFile{Name: u.Name, Data: []byte(body)}, UnitDirectory)
		_, _ = expectedProperties(UnitFile{Data: []byte(body)})
	})
}
