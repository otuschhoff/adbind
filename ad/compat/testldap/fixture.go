// Package testldap bridges application qualification to private protected peers.
package testldap

import core "github.com/otuschhoff/adbind/ad/internal/testldap"

type (
	// Fixture owns a private protected LDAP test peer.
	Fixture = core.Fixture
	// Handler handles requests received by the peer.
	Handler = core.Handler
)

// Legacy test fixture constructor and LDAP message helpers.
//
//nolint:gochecknoglobals // Preserve assignability of existing fixture bindings.
var (
	New       = core.New
	Entry     = core.Entry
	Done      = core.Done
	Message   = core.Message
	RequestID = core.RequestID
)
