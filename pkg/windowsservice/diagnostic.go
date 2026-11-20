package windowsservice

import (
	"fmt"
	"os"

	"github.com/otuschhoff/adbind/pkg/logging"
)

func diagnostic(code string) {
	diagnosticTo(nil, code)
}

func diagnosticTo(logger *logging.Logger, code string) {
	fmt.Fprintf(os.Stderr, "adbind service diagnostic: code=%s\n", code)
	event := logging.Event{
		ID: logging.EventSink, Severity: logging.SevError,
		Component: "windowsservice", ErrorCode: code,
	}
	emit := logging.Emit
	if logger != nil {
		emit = logger.Emit
	}
	if err := emit(event); err != nil {
		fmt.Fprintln(os.Stderr, "adbind service diagnostic: code=diagnostic_delivery_failed")
	}
}
