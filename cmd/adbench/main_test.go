package main

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestHistogramQuantiles(t *testing.T) {
	var hist histogram
	for index := 0; index < 100; index++ {
		hist.observe(time.Microsecond)
	}
	if hist.percentile(50) != 1024 || hist.percentile(99) != 1024 {
		t.Fatal("incorrect bounded quantile")
	}
}

func TestRunRejectsUnboundedInputs(t *testing.T) {
	for _, config := range []settings{{Duration: time.Second, Workers: 65, Entries: 10}, {Duration: time.Second, Workers: 1, Entries: 100001}, {Duration: time.Second, Workers: 1, Entries: 10, Warmup: time.Second}} {
		var output bytes.Buffer
		if run(context.Background(), config, json.NewEncoder(&output)) == nil {
			t.Fatal("unbounded config accepted")
		}
	}
}
