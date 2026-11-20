// Package credential bridges legacy application owners to SDK-private mechanics.
// SDK feature packages must import the private implementation instead.
package credential

import core "github.com/otuschhoff/adbind/ad/internal/credential"

type (
	Cache              = core.Cache
	Lease              = core.Lease
	Control            = core.Control
	Transport          = core.Transport
	ClientCacheOptions = core.ClientCacheOptions
	TicketInfo         = core.TicketInfo
	GSSAPIClient       = core.GSSAPIClient
)

const MaxSASLToken = core.MaxSASLToken

var (
	ErrClientCapacity               = core.ErrClientCapacity
	ErrClientExpired                = core.ErrClientExpired
	NewMemoryClientCacheWithOptions = core.NewMemoryClientCacheWithOptions
	EraseCredentialExport           = core.EraseCredentialExport
	Authenticate                    = core.Authenticate
	ServiceTicket                   = core.ServiceTicket
	ServiceTicketObserved           = core.ServiceTicketObserved
	Metadata                        = core.Metadata
	Configure                       = core.Configure
	SplitSPNRealm                   = core.SplitSPNRealm
	EnsureRealmKDCs                 = core.EnsureRealmKDCs
	NewGSSAPIClient                 = core.NewGSSAPIClient
)
