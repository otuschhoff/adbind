//go:build !windows

package dns

func loadOSDNSServers() []string { return loadOSDNSServersFromResolvConf() }
