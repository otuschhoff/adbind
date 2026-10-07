package hostconfig

import (
	"context"
	"errors"
	"testing"
)

func TestWindowsNeverFillsOrAppliesUnixHostDefaults(t *testing.T) {
	if defaults := (Policy{}).WithDefaults(); defaults != (Policy{}) {
		t.Fatal("Windows host policy inherited Unix paths", defaults)
	}
	for _, policy := range []Policy{{Resolver: true}, {Kerberos: true}, {SSH: true}} {
		if err := policy.Validate(); !errors.Is(err, ErrUnsupported) {
			t.Fatal("Windows accepted Linux host integration", err)
		}
		if plan, err := Render(policy, RenderInput{}); plan != nil || !errors.Is(err, ErrUnsupported) {
			t.Fatal("Windows rendered Linux host files", err)
		}
	}
	if err := ValidateAndReloadSSH(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Fatal("Windows attempted SSH/systemctl integration", err)
	}
}
