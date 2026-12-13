package multidc_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/otuschhoff/adbind/ad/multidc"
)

func TestStrictReadPreservesReplicaOrder(t *testing.T) {
	t.Parallel()
	replicas := []multidc.Replica{
		{Host: "dc1.example.test", Role: multidc.RoleWritable},
		{Host: "dc2.example.test", Role: multidc.RoleWritable},
		{Host: "rodc1.example.test", Role: multidc.RoleRODC},
	}
	boom := errors.New("unreachable")
	got := multidc.StrictRead(t.Context(), replicas, 2, time.Second, func(_ context.Context, r multidc.Replica) (string, error) {
		if r.Host == "dc2.example.test" {
			return "", boom
		}
		return r.Host + ":ok", nil
	})
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	if got[0].Value != "dc1.example.test:ok" || got[0].Err != nil {
		t.Fatalf("got[0] = %+v", got[0])
	}
	if !errors.Is(got[1].Err, boom) {
		t.Fatalf("got[1] = %+v, want boom", got[1])
	}
	if got[2].Value != "rodc1.example.test:ok" || got[2].Err != nil {
		t.Fatalf("got[2] = %+v", got[2])
	}
}
