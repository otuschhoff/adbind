package logging

import "errors"

func validateLoggingOptions(opts Options) error {
	if opts.MirrorFilePath != "" {
		return errors.New("Windows file log mirroring is not implemented; bounded file logging is W11")
	}
	return nil
}

func isRunningUnderSystemd() bool { return false }
func isJournalAvailable() bool    { return false }
func sendJournal(string, Severity) error {
	return errors.New("systemd journal is unsupported on Windows")
}
