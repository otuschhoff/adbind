//go:build !windows

package config

import (
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/otuschhoff/adbind/pkg/keytabutil"
)

func nativeWindowsProxy() bool { return false }

func validateHostProfile(string) error { return nil }

func (c *Config) resolveJoinIdentity() error {
	if runtime.GOOS != "linux" || c.Profile() != LinuxWinbindProfile || c.Kerberos == nil {
		return nil
	}
	identity, err := keytabutil.ReadJoinIdentityFile(c.Kerberos.Keytab, c.Kerberos.JoinIdentityFile)
	if err != nil {
		return fmt.Errorf("read join identity metadata: %w", err)
	}
	if identity == nil {
		return nil
	}
	if !strings.EqualFold(c.Domain.DNSDomain, identity.Domain) {
		return errors.New("configured domain conflicts with root-controlled join identity")
	}
	if c.Kerberos.Principal != "" && !strings.EqualFold(c.Kerberos.Principal, identity.Principal) {
		return errors.New("explicit kerberos.principal conflicts with root-controlled join identity")
	}
	c.Kerberos.Principal = identity.Principal
	c.Kerberos.JoinIdentity = identity
	c.principalSelection = keytabutil.Selection{Principal: identity.Principal, Source: "join_metadata"}
	return nil
}
