package dns

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLookupHostCachedContextAlreadyCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if addresses, err := LookupHostCachedContext(ctx, nil, "must-not-be-resolved.invalid"); !errors.Is(err, context.Canceled) || addresses != nil {
		t.Fatalf("lost cancellation before resolver selection: %v %v", addresses, err)
	}
	ctx, stop := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer stop()
	if addresses, err := LookupHostCachedContext(ctx, nil, "must-not-be-resolved.invalid"); !errors.Is(err, context.DeadlineExceeded) || addresses != nil {
		t.Fatalf("lost caller deadline before resolver selection: %v %v", addresses, err)
	}
}
