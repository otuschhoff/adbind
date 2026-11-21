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

func TestExchangeDiagnosticsAreSeparateRedactedAndComposed(t *testing.T) {
	var output bytes.Buffer
	var localEvents, parentEvents []ExchangeEvent
	logger := slog.New(slog.NewTextHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	local := Hooks{
		Logger: logger, Observe: func(context.Context, Event) { t.Fatal("exchange became an operation event") },
		Exchange: func(_ context.Context, event ExchangeEvent) { localEvents = append(localEvents, event) },
	}
	parent := Hooks{Logger: logger, Exchange: func(_ context.Context, event ExchangeEvent) { parentEvents = append(parentEvents, event) }}
	hooks := local.WithExchanges(parent)
	event := ExchangeEvent{
		Protocol: "kerberos", Request: "AS-REQ", Server: "dc.example.test:88",
		Address: "192.0.2.1:88", Transport: "tcp",
	}
	for i, test := range []struct {
		err  error
		want Outcome
	}{
		{nil, Success},
		{context.Canceled, Canceled},
		{context.DeadlineExceeded, Deadline},
		{errors.New("secret-password user@example.test"), Failed},
	} {
		hooks.Exchanged(t.Context(), event, time.Now(), test.err)
		if len(localEvents) != i+1 || len(parentEvents) != i+1 {
			t.Fatal("expected one exchange event per hook", localEvents, parentEvents)
		}
		if localEvents[i].Outcome != test.want || parentEvents[i].Outcome != test.want {
			t.Fatal("exchange outcome lost", localEvents, parentEvents)
		}
	}
	text := output.String()
	if len(localEvents) != 4 || len(parentEvents) != 4 || strings.Count(text, "AD SDK exchange completed") != 4 ||
		strings.Contains(text, "secret-password") || strings.Contains(text, "user@") ||
		!strings.Contains(text, event.Server) || !strings.Contains(text, event.Address) {
		t.Fatal("exchange composition duplicated logs or leaked errors", text)
	}
	Hooks{}.Exchanged(t.Context(), event, time.Now(), nil)
	if output.String() != text {
		t.Fatal("unrelated owner wrote exchange diagnostics")
	}
}
