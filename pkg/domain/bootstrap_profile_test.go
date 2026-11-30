package domain

import (
	"context"
	"errors"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestWindowsProfileCannotStartLegacyInfrastructure(t *testing.T) {
	cfg := &config.Config{Runtime: config.RuntimeConfig{Profile: config.WindowsProxyProfile}}
	ctx := context.Background()
	if instance, err := StartFromApp(ctx, nil, cfg, BootstrapOptions{}); instance != nil || !errors.Is(err, config.ErrRuntimeUnsupported) {
		t.Fatal("legacy domain accepted Windows profile", err)
	}
	if infrastructure, err := StartInfrastructureWithForwarders(nil, cfg, BootstrapOptions{}, InfrastructureForwarders{}); infrastructure != nil || !errors.Is(err, config.ErrRuntimeUnsupported) {
		t.Fatal("legacy listeners accepted Windows profile", err)
	}
	if instance, err := StartGenerationFromApp(ctx, nil, cfg, BootstrapOptions{}, nil); instance != nil || !errors.Is(err, config.ErrRuntimeUnsupported) {
		t.Fatal("legacy generation accepted Windows profile", err)
	}
}
