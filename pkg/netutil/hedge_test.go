package netutil

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestHedgeEmptyCanceledAndDisabledTimer(t *testing.T) {
	retry := func(error) bool { return true }
	result, err := Hedge(context.Background(), func() (func(context.Context) (int, error), bool) {
		return nil, false
	}, time.Millisecond, retry, nil)
	if err == nil || result.Attempts != 0 {
		t.Fatal("empty admission succeeded", result, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	result, err = Hedge(ctx, func() (func(context.Context) (int, error), bool) {
		t.Fatal("canceled read admitted work")
		return nil, false
	}, time.Millisecond, retry, nil)
	if !errors.Is(err, context.Canceled) || result.Attempts != 0 {
		t.Fatal(result, err)
	}
	calls := 0
	result, err = Hedge(context.Background(), func() (func(context.Context) (int, error), bool) {
		calls++
		return func(context.Context) (int, error) {
			if calls == 1 {
				time.Sleep(10 * time.Millisecond)
				return 0, errors.New("retry")
			}
			return 7, nil
		}, true
	}, -1, retry, nil)
	if err != nil || result.Value != 7 || result.Attempts != 2 || calls != 2 {
		t.Fatal("disabled timer lost immediate failure failover", result, calls, err)
	}
}

func TestHedgeJoinsAndDiscardsEveryNonWinner(t *testing.T) {
	var completed, discarded atomic.Int32
	ready := make(chan struct{})
	admitted := 0
	result, err := Hedge(context.Background(), func() (func(context.Context) (int, error), bool) {
		admitted++
		value := admitted
		return func(context.Context) (int, error) {
			if value == 2 {
				close(ready)
			}
			<-ready
			completed.Add(1)
			return value, nil
		}, true
	}, time.Millisecond, func(error) bool { return true }, func(int) { discarded.Add(1) })
	if err != nil || result.Attempts != 2 || completed.Load() != 2 || discarded.Load() != 1 {
		t.Fatal("return preceded join or loser ownership was lost", result, err, completed.Load(), discarded.Load())
	}
}
