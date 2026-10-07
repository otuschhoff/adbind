package logging

import "errors"

func validateLoggingOptions(Options) error { return nil }

func isRunningUnderSystemd() bool { return false }
func isJournalAvailable() bool    { return false }
func sendJournal(string, Severity) error {
	return errors.New("systemd journal is unsupported on Windows")
}
