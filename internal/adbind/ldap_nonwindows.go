//go:build !windows

package adbind

import (
	"errors"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

const protectionModeGSSSeal = "gss_seal"

func linuxProxyMachineConfig(cfg *config.Config, base ldapclient.Config) (ldapclient.Config, error) {
	if cfg == nil {
		return ldapclient.Config{}, errors.New("LDAP machine proxy requires configuration")
	}
	settings, err := cfg.EffectiveProxySettings()
	if err != nil {
		return ldapclient.Config{}, fmt.Errorf("resolve LDAP machine proxy settings: %w", err)
	}
	trust, err := cfg.LDAPTrust().WithProtection(settings.LDAPProxy.Protection)
	if err != nil {
		return ldapclient.Config{}, fmt.Errorf("apply LDAP machine proxy protection: %w", err)
	}
	base.Protection, base.Trust = settings.LDAPProxy.Protection, trust
	base.UseTLS = base.Protection != protectionModeGSSSeal
	base.Isolated, base.ProxySearch = true, true
	return base, nil
}

func linuxProxyMachineReady(current *domain.Domain) bool {
	if current == nil {
		return false
	}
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
