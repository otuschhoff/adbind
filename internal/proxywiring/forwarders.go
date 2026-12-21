// Package proxywiring connects the daemon's generation manager to its proxy listeners.
package proxywiring

import (
	"path/filepath"

	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/adbind/pkg/proxylisteners"
	"github.com/otuschhoff/adbind/pkg/reconfigure"
)

// Forwarders binds listener callbacks to the manager, not to a single generation.
func Forwarders(manager *reconfigure.Manager, guard *netutil.LoopGuard, stateDir string) proxylisteners.Forwarders {
	forwarders := proxylisteners.Forwarders{
		LoopGuard:          guard,
		LDAPStateDirectory: LDAPStateDirectory(stateDir),
	}
	if manager != nil {
		forwarders.DNS = manager.ForwardDNS
		forwarders.Kerberos = manager.ForwardKRB
		forwarders.ServeLDAP = manager.ServeLDAP
	}
	return forwarders
}

// LDAPStateDirectory is shared by the listener and LDAP generation setup.
func LDAPStateDirectory(stateDir string) string {
	return filepath.Join(stateDir, "ldap")
}
