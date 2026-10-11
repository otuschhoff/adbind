package reconfigure

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestWindowsNeverPreparesUnsupportedProfiles(t *testing.T) {
	for _, profile := range []string{"", config.LinuxWinbindProfile, config.WindowsProxyProfile} {
		prepares := 0
		manager := New(func(context.Context, *config.Config) (Candidate, error) {
			prepares++
			return Candidate{}, nil
		})
		source := func(context.Context) (Snapshot, error) {
			return Snapshot{Config: &config.Config{Runtime: config.RuntimeConfig{Profile: profile}, LDAP: config.LDAPConfig{UseTLS: true}}}, nil
		}
		err := manager.Reload(context.Background(), source, false)
		if err == nil || prepares != 0 || manager.Status().Generation != 0 {
			t.Fatal("unsupported native runtime prepared resources", profile, err)
		}
		if profile == config.WindowsProxyProfile && !errors.Is(err, config.ErrRuntimeUnsupported) {
			t.Fatal("unfinished Windows runtime returned the wrong error", err)
		}
		if profile != config.WindowsProxyProfile && !strings.Contains(err.Error(), "unsupported on Windows") {
			t.Fatal("Linux runtime returned the wrong error", err)
		}
		if err := manager.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
}
