package config

import "errors"

func nativeWindowsProxy() bool { return true }

func (c *Config) resolveJoinIdentity() error { return nil }

func validateHostProfile(profile string) error {
	if profile != WindowsProxyProfile {
		return errors.New("linux_winbind profile is unsupported on Windows; configure windows_proxy")
	}
	return nil
}
