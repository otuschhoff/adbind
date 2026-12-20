//go:build !windows

package adbind

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

func linuxProxyMachineConfig(cfg *config.Config, base ldapclient.Config) (ldapclient.Config, error) {
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return ldapclient.Config{}, fmt.Errorf("resolve LDAP machine proxy settings: %w", err)
	}
	trust, err := cfg.LDAPTrust().WithProtection(settings.LDAPProxy.Protection)
	if err != nil {
		return ldapclient.Config{}, fmt.Errorf("apply LDAP machine proxy protection: %w", err)
	}
	base.Protection, base.Trust = settings.LDAPProxy.Protection, trust
	base.UseTLS = base.Protection != "gss_seal"
	base.Isolated, base.ProxySearch = true, true
	return base, nil
}

func linuxProxyMachineReady(current *domain.Domain) bool {
	sessions, err := current.BorrowProxyReadSessions()
	if err != nil {
		return false
	}
	ready := false
	for _, session := range sessions {
		ready = ready || session.Current()
		session.Close()
	}
	return ready
}
