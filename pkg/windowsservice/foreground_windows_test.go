package windowsservice

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
	"github.com/otuschhoff/adbind/pkg/windowsplatform"
	"github.com/otuschhoff/gokrb5/v9/keytab"
)

func TestForegroundSourcePrivateIdentityAndRejectedCredentialReplacement(t *testing.T) {
	root := filepath.Join(t.TempDir(), "private")
	if err := windowsplatform.PreparePrivateDirectory(root); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "fixture.keytab")
	kt := keytab.New()
	if err := kt.AddEntry("FIXTURE$", "EXAMPLE.TEST", []byte("synthetic-fixture-not-an-AD-password"), time.Unix(1, 0), 1, 18); err != nil {
		t.Fatal(err)
	}
	body, err := kt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	file, err := windowsplatform.OpenPrivateFile(key, true)
	if err != nil {
		t.Fatal(err)
	}
	_, writeErr := file.Write(body)
	clear(body)
	if writeCloseErr := errors.Join(writeErr, file.Close()); writeCloseErr != nil {
		t.Fatal(writeCloseErr)
	}
	path := filepath.Join(root, "config.yaml")
	yaml := fmt.Sprintf("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nkerberos: {keytab: '%s'}\n", key)
	if writeFileErr := os.WriteFile(path, []byte(yaml), 0o600); writeFileErr != nil {
		t.Fatal(writeFileErr)
	}
	source := ForegroundSource(nil, path, nil)
	original, err := source(t.Context())
	if err != nil || original.Config == nil || original.Config.Kerberos.Principal != "FIXTURE$@EXAMPLE.TEST" {
		t.Fatal("private source did not resolve its usable machine identity", err)
	}
	if err := os.WriteFile(key, []byte("corrupt replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := source(t.Context()); err == nil {
		t.Fatal("corrupt credential source accepted")
	}
	if original.Config.Kerberos.Principal != "FIXTURE$@EXAMPLE.TEST" {
		t.Fatal("invalid replacement mutated the original resolved snapshot")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := source(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("cancelled private source accepted", err)
	}
}

func TestForegroundRiskAcknowledgmentsPrecedeStateOrAD(t *testing.T) {
	for _, policy := range []string{"auth: {mode: race}", "auth: {password_cache: {enabled: true}}"} {
		t.Run(policy, func(t *testing.T) {
			cfg, err := config.ParseConfigPlan(nil, []byte("runtime: {profile: windows_proxy}\ndomain: {dns_domain: example.test}\nldap_proxy: {"+policy+"}\n"))
			if err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(t.TempDir(), "must-not-exist")
			source := func(ctx context.Context) (reconfigure.Snapshot, error) {
				if err := ctx.Err(); err != nil {
					return reconfigure.Snapshot{}, fmt.Errorf("read fixture source: %w", err)
				}
				return reconfigure.Snapshot{Config: cfg}, nil
			}
			opts := InstalledOptions{Name: "adbind-w16-risk", StateDirectory: state}
			if err := RunProxyForeground(t.Context(), func(*logging.Logger) reconfigure.Source { return source }, opts); err == nil {
				t.Fatal("unacknowledged risk proceeded to bootstrap")
			}
			if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("risk failure created platform state", err)
			}
		})
	}
}
