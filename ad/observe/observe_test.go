package observe

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestOptionalInstanceDiagnostics(t *testing.T) {
	global := slog.Default()
	var output bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	var events []Event
	hooks := Hooks{Logger: logger, Observe: func(_ context.Context, event Event) { events = append(events, event) }}
	for i, test := range []struct {
		err  error
		want Outcome
	}{
		{nil, Success},
		{context.Canceled, Canceled},
		{context.DeadlineExceeded, Deadline},
		{errors.New("secret-key recipient@example.test"), Failed},
	} {
		hooks.Completed(t.Context(), "shared_work", time.Now(), test.err)
		if len(events) != i+1 {
			t.Fatal("expected one completion event", events)
		}
		if events[i].Outcome != test.want {
			t.Fatal("wrong outcome", events)
		}
	}
	before := output.String()
	var other bytes.Buffer
	Hooks{Logger: slog.New(slog.NewTextHandler(&other, &slog.HandlerOptions{Level: slog.LevelDebug}))}.
		Completed(t.Context(), "shared_work", time.Now(), nil)
	Hooks{}.Completed(t.Context(), "shared_work", time.Now(), errors.New("other"))
	if output.String() != before || slog.Default() != global ||
		strings.Contains(before, "secret-key") || strings.Contains(before, "recipient@") ||
		!strings.Contains(before, "shared_work") || other.Len() == 0 || len(events) != 4 {
		t.Fatal("diagnostics leaked request data or changed global logging", before)
	}
}
