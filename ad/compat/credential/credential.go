// Package credential bridges legacy application owners to SDK-private mechanics.
// SDK feature packages must import the private implementation instead.
package credential

import core "github.com/otuschhoff/adbind/ad/internal/credential"

type (
	// Cache stores short-lived credential clients.
	Cache = core.Cache
	// Lease grants temporary access to a cached client.
	Lease = core.Lease
	// Control configures credential generation lifecycle.
	Control = core.Control
	// Transport supplies credential exchange operations.
	Transport = core.Transport
	// ClientCacheOptions configures credential cache bounds and lifecycle.
	ClientCacheOptions = core.ClientCacheOptions
	// TicketInfo holds service ticket metadata.
	TicketInfo = core.TicketInfo
	// GSSAPIClient implements the credential-backed GSSAPI client.
	GSSAPIClient = core.GSSAPIClient
)

// MaxSASLToken bounds a SASL token.
const MaxSASLToken = core.MaxSASLToken

// Legacy credential errors and operations supplied by the shared implementation.
//
//nolint:gochecknoglobals // Preserve assignability of existing function-valued exports.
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
