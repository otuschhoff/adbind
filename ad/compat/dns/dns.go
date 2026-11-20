// Package dns bridges the application's legacy wire-cache and resolver APIs.
// SDK feature packages use the private implementation directly.
package dns

import "github.com/otuschhoff/adbind/ad/internal/dnsclient"

type (
	// Cache retains bounded wire answers and coalesces their producers.
	Cache = dnsclient.Cache
	// Entry is a packed DNS response with retention metadata.
	Entry = dnsclient.Entry
	// CacheOptions sets the cache bounds, clock, and error reporting.
	CacheOptions = dnsclient.CacheOptions
	// Store is the optional persistence boundary for wire answers.
	Store = dnsclient.Store
	// Resolver queries the configured server plan and optionally caches answers.
	Resolver = dnsclient.Resolver
	// Dial opens one connection to the selected DNS endpoint.
	Dial = dnsclient.Dial
)

// Wire-cache key prefix and retention bounds shared with the resolver.
const (
	Prefix                 = dnsclient.Prefix
	DefaultCacheMaxEntries = dnsclient.DefaultCacheMaxEntries
	DefaultCacheMaxBytes   = dnsclient.DefaultCacheMaxBytes
	MinCacheEntries        = dnsclient.MinCacheEntries
	MaxCacheEntries        = dnsclient.MaxCacheEntries
	MinCacheBytes          = dnsclient.MinCacheBytes
	MaxCacheBytes          = dnsclient.MaxCacheBytes
)

// ErrCorrupt identifies a corrupt wire-cache entry.
var ErrCorrupt = dnsclient.ErrCorrupt

//nolint:gochecknoglobals // Keep the existing exported resolver bindings assignable for source compatibility.
var (
	// NewCache creates a bounded cache with optional persistence.
	NewCache = dnsclient.NewCache
	// Key constructs the cache key for a DNS name and question type.
	Key = dnsclient.Key
	// TTL reports the response lifetime allowed by its records and the negative limit.
	TTL = dnsclient.TTL
	// Exchange queries a selected endpoint and returns a validated response.
	Exchange = dnsclient.Exchange
	// NegativeCacheable reports whether every lookup failure establishes absence.
	NegativeCacheable = dnsclient.NegativeCacheable
)

// LookupPlanReason explains why the preferred tier was selected.
type LookupPlanReason = dnsclient.LookupPlanReason

//nolint:gochecknoglobals // Keep the existing exported tier bindings assignable for source compatibility.
var (
	// NewTiers creates an empty DNS tier manager.
	NewTiers = dnsclient.NewTiers
	// NormalizeDomainKey canonicalizes the domain key used for DNS routing.
	NormalizeDomainKey = dnsclient.NormalizeDomainKey
	// IsDomainMatch reports whether a normalized name is at or below a domain.
	IsDomainMatch = dnsclient.IsDomainMatch
	// RemoveServers filters endpoints by case-insensitive name without changing their order.
	RemoveServers = dnsclient.RemoveServers
)
