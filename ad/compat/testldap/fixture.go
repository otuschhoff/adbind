// Package testldap bridges application qualification to private protected peers.
package testldap

import core "github.com/otuschhoff/adbind/ad/internal/testldap"

type (
	Fixture = core.Fixture
	Handler = core.Handler
)

var (
	New       = core.New
	Entry     = core.Entry
	Done      = core.Done
	Message   = core.Message
	RequestID = core.RequestID
)
