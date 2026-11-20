package windowsinstall

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/windowsservice"
)

func TestShownConfigurationCannotSerializeBindCredentials(t *testing.T) {
	cfg := &config.Config{LDAP: config.LDAPConfig{
		BindDN: "private-bind-identity", BindPassword: "private-bind-value",
		BaseDN: "DC=example,DC=test", Protection: "tls", UseTLS: true,
	}}
	body, err := json.Marshal(nonSecretConfig(cfg))
	if err != nil || strings.Contains(string(body), "private-bind") || strings.Contains(string(body), "BindPassword") ||
		!strings.Contains(string(body), "DC=example,DC=test") {
		t.Fatal("non-secret configuration shape leaked or lost metadata", err)
	}
}

type fakeControl struct {
	steps                                     []string
	stopErr, disableErr, startErr, inspectErr error
	view                                      ServiceView
	views                                     []ServiceView
}

func (f *fakeControl) snapshot(context.Context) (ServiceView, error) {
	f.steps = append(f.steps, "inspect")
	if len(f.views) > 0 {
		f.view, f.views = f.views[0], f.views[1:]
	}
	return f.view, f.inspectErr
}

func (f *fakeControl) stop(context.Context) error {
	f.steps = append(f.steps, "stop")
	f.view.SCMState, f.view.Readiness, f.view.Daemon = "stopped", "unavailable", nil
	return f.stopErr
}

func (f *fakeControl) disable(context.Context) error {
	f.steps = append(f.steps, "disable")
	f.view.Startup = "disabled"
	return f.disableErr
}

func (f *fakeControl) start(context.Context) error {
	f.steps = append(f.steps, "start")
	return f.startErr
}

func TestManageLimitsAndUnixUnsupported(t *testing.T) {
	for _, opts := range []ManageOptions{{Name: "other"}, {Name: "adbind/host"}, {Timeout: -time.Second}, {Timeout: 31 * time.Second}} {
		if _, err := normalizeManage(opts); err == nil {
			t.Fatalf("accepted unsafe options %+v", opts)
		}
	}
	opts, err := normalizeManage(ManageOptions{})
	if err != nil || opts.Name != "adbind" || opts.Timeout != 30*time.Second {
		t.Fatal("invalid defaults", opts, err)
	}
}

func TestDisablePreservesInstallationMetadataAndStopsBeforeDisabling(t *testing.T) {
	fake := &fakeControl{view: ServiceView{SchemaVersion: 1, Installed: true, Name: "adbind-test", Generation: 4}}
	view, err := mutateService(t.Context(), ManageOptions{}, "disable", fake)
	if err != nil || view.Generation != 4 || !view.Installed || view.Startup != "disabled" || view.SCMState != "stopped" {
		t.Fatal("disable outcome", view, err)
	}
	if len(fake.steps) != 3 || fake.steps[0] != "stop" || fake.steps[1] != "disable" || fake.steps[2] != "inspect" {
		t.Fatal("disable order", fake.steps)
	}
}

func TestMutationsSurfaceEachFailureAndNeverStartAfterStopFailure(t *testing.T) {
	cause := errors.New("fixture failure")
	for _, step := range []string{"stop", "disable", "start", "inspect"} {
		t.Run(step, func(t *testing.T) {
			fake := &fakeControl{}
			op := "restart"
			switch step {
			case "stop":
				fake.stopErr = cause
			case "disable":
				op, fake.disableErr = "disable", cause
			case "start":
				fake.startErr = cause
			case "inspect":
				fake.inspectErr = cause
			}
			view, err := mutateService(t.Context(), ManageOptions{}, op, fake)
			if !errors.Is(err, cause) || view.SchemaVersion != 0 {
				t.Fatal("failure became success-shaped", view, err)
			}
			if step == "stop" && len(fake.steps) != 1 {
				t.Fatal("mutation after failed stop", fake.steps)
			}
		})
	}
	fake := &fakeControl{}
	if _, err := mutateService(t.Context(), ManageOptions{}, "delete", fake); err == nil || len(fake.steps) != 0 {
		t.Fatal("unknown operation mutated service", err, fake.steps)
	}
}

func TestRestartResponsiveDegradedVersusRequireReady(t *testing.T) {
	degraded := ServiceView{
		SchemaVersion: 1, Installed: true, SCMState: "running", Readiness: "degraded",
		Daemon: &windowsservice.Status{ProcessState: "running", Readiness: "degraded"},
	}
	fake := &fakeControl{views: []ServiceView{degraded}}
	view, err := mutateService(t.Context(), ManageOptions{}, "restart", fake)
	if err != nil || view.Readiness != "degraded" {
		t.Fatal("responsive degraded restart refused", view, err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()
	fake = &fakeControl{views: []ServiceView{degraded}}
	if _, err := mutateService(ctx, ManageOptions{RequireReady: true}, "restart", fake); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("require-ready hid degraded deadline", err)
	}
	ready := degraded
	ready.Readiness = "ready"
	fake = &fakeControl{views: []ServiceView{degraded, ready}}
	if view, err := mutateService(t.Context(), ManageOptions{RequireReady: true}, "restart", fake); err != nil || view.Readiness != "ready" {
		t.Fatal("readiness transition failed", view, err)
	}
}

func TestInspectNonReadyDeadlineIsStillAnInspectedStatus(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Millisecond)
	defer cancel()
	fake := &fakeControl{view: ServiceView{SchemaVersion: 1, Installed: true, SCMState: "running", Readiness: "degraded"}}
	view, err := inspectService(ctx, ManageOptions{RequireReady: true}, fake)
	if err != nil || view.Readiness != "degraded" {
		t.Fatal("non-ready became inspection failure", view, err)
	}
	ctx, cancel = context.WithCancel(t.Context())
	cancel()
	if _, err := inspectService(ctx, ManageOptions{}, fake); !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation lost", err)
	}
}
