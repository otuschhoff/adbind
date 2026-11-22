//go:build !windows

package logging

import (
	"fmt"
	"os"

	"github.com/coreos/go-systemd/v22/journal"
)

func validateLoggingOptions(Options) error { return nil }

func isRunningUnderSystemd() bool {
	return os.Getenv("INVOCATION_ID") != "" || os.Getenv("JOURNAL_STREAM") != ""
}

func isJournalAvailable() bool {
	_, err := os.Stat("/run/systemd/journal/socket")
	return err == nil
}

func sendJournal(msg string, severity Severity) error {
	if err := journal.Send(msg, journal.Priority(severity), map[string]string{"PRIORITY": fmt.Sprintf("%d", severity)}); err != nil {
		return fmt.Errorf("send journal entry: %w", err)
	}
	return nil
}
