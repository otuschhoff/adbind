package automount

import (
	"context"
	"testing"

	"github.com/otuschhoff/adbind/pkg/config"
)

func TestReadLiveGenerationRequiresEnabledPolicy(t *testing.T) {
	for _, cfg := range []*config.Config{nil, {}} {
		generation, err := ReadLiveGeneration(context.Background(), nil, cfg)
		if generation != nil || err == nil {
			t.Fatalf("disabled or missing configuration accepted: generation=%v error=%v", generation, err)
		}
	}
}
