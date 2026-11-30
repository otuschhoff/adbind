package krb5

import (
	"context"
	"time"

	credential "github.com/otuschhoff/adbind/ad/compat/credential"
	"github.com/otuschhoff/adbind/pkg/dns"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/gokrb5/v8/client"
	krbconfig "github.com/otuschhoff/gokrb5/v8/config"
	"github.com/otuschhoff/gokrb5/v8/keytab"
)

// ClientCache manages Kerberos client instances with caching support.
// Multiple clients may be needed when using different keytabs or principals.
type ClientCache interface {
	Acquire(context.Context, string, func(context.Context) (*client.Client, error)) (*ClientLease, bool, error)
	Close(context.Context) error
	// GetOrCreate retrieves a cached Kerberos client or creates a new one.
	// Returns (client, wasInCache, error).
	GetOrCreate(cacheKey string, creator func() (*client.Client, error)) (*client.Client, bool, error)

	// Clear removes all cached clients.
	Clear()

	// SetDebug enables/disables debug logging for cache operations.
	SetDebug(enabled bool)
}

// ConfigBuilder constructs and manages Kerberos configuration.
// It handles realm configuration, KDC discovery, and TGS ticket options.
type ConfigBuilder interface {
	// NewConfig creates a fresh in-memory Kerberos configuration.
	NewConfig() *krbconfig.Config

	// EnsureRealm adds a KDC for a realm if not already present.
	EnsureRealm(cfg *krbconfig.Config, realm, kdc string)

	// EnsureTGSOptions configures TGS ticket options (canonicalization, renewal, etc).
	EnsureTGSOptions(cfg *krbconfig.Config)

	// MakeCacheKey creates a stable cache key for a principal.
	MakeCacheKey(principal string) string

	// SetDebug enables/disables debug logging for config operations.
	SetDebug(enabled bool)
}

// Authenticator handles GSSAPI authentication to LDAP servers.
// It manages SPN generation, service ticket acquisition, and bind attempts.
type Authenticator interface {
	// AuthenticateToServer performs GSSAPI authentication to an LDAP server.
	// Returns error if authentication fails.
	AuthenticateToServer(conn any, config Config, serverHost, kdcAddr string) error

	// GetServiceTicket retrieves a Kerberos service ticket for an SPN.
	GetServiceTicket(krbClient *client.Client, spn string, debugMode bool) ([]string, error)

	// StripSPNRealm removes the realm component from a service principal name.
	StripSPNRealm(spn string) string

	// SetDebug enables/disables debug logging for authenticator operations.
	SetDebug(debugKrb5, debugGSSAPI, debugSPN bool)
}

// TicketCache manages ticket expiry and status information.
type TicketCache interface {
	// GetTicketExpiry retrieves the expiry time for a cached ticket SPN.
	GetTicketExpiry(krbClient *client.Client, spn string) (time.Time, bool)

	// GetCacheJSON returns cached ticket information as JSON.
	GetCacheJSON(krbClient *client.Client) (string, error)

	// GetTGTExpiry retrieves the expiry time for the Kerberos TGT.
	GetTGTExpiry(krbClient *client.Client, realm string) (time.Time, bool)

	// FormatExpiry formats a ticket expiry time for logging.
	FormatExpiry(expiry time.Time) string

	// SetDebug enables/disables debug logging for ticket cache operations.
	SetDebug(enabled bool)
}

// Config holds Kerberos authentication configuration.
type Config struct {
	Metrics  *stats.Collector
	Resolver *dns.CachingResolver

	// Keytab path for authentication
	Keytab string

	// Principal in the form username@REALM
	Principal string

	// ServiceSPN is an optional override for the LDAP service principal name
	ServiceSPN string

	// DNSDomain is the AD domain (used as default realm)
	DNSDomain string

	// Domain is the NetBIOS domain name (used in SPN construction)
	Domain string

	// DebugKrb5 enables detailed Kerberos protocol logging
	DebugKrb5 bool

	// DebugKrb5Cache enables Kerberos cache hit/miss logging
	DebugKrb5Cache bool

	// DebugGSSAPI enables GSSAPI authentication logging
	DebugGSSAPI bool

	// DebugGSSAPISPNCandidates logs all SPN candidates attempted
	DebugGSSAPISPNCandidates bool
}

// LoadKeytabFunc defines a function that loads a Kerberos keytab file.
type LoadKeytabFunc func(path string) (*keytab.Keytab, error)

// TicketInfo holds information about a cached Kerberos ticket.
type TicketInfo = credential.TicketInfo
