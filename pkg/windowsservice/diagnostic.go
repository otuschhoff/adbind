package windowsservice

import (
	"fmt"
	"os"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func diagnosticTo(logger *logging.Logger, code string) {
	fmt.Fprintf(os.Stderr, "adbind service diagnostic: code=%s\n", code)
	if logger == nil {
		return
	}
	event := logging.Event{
		ID: logging.EventSink, Severity: logging.SevError,
		Component: "windowsservice", ErrorCode: code,
	}
	if err := logger.Emit(event); err != nil {
		fmt.Fprintln(os.Stderr, "adbind service diagnostic: code=diagnostic_delivery_failed")
	}
}
