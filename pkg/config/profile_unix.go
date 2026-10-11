//go:build !windows

package config

func nativeWindowsProxy() bool { return false }

func validateHostProfile(string) error { return nil }
