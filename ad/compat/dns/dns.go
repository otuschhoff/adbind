// Package dns bridges the application's legacy wire-cache and resolver APIs.
// SDK feature packages use the private implementation directly.
package dns

import "github.com/otuschhoff/adbind/ad/internal/dnsclient"

type (
	Cache        = dnsclient.Cache
	Entry        = dnsclient.Entry
	CacheOptions = dnsclient.CacheOptions
	Store        = dnsclient.Store
	Resolver     = dnsclient.Resolver
	Dial         = dnsclient.Dial
)

const (
	Prefix                 = dnsclient.Prefix
	DefaultCacheMaxEntries = dnsclient.DefaultCacheMaxEntries
	DefaultCacheMaxBytes   = dnsclient.DefaultCacheMaxBytes
	MinCacheEntries        = dnsclient.MinCacheEntries
	MaxCacheEntries        = dnsclient.MaxCacheEntries
	MinCacheBytes          = dnsclient.MinCacheBytes
	MaxCacheBytes          = dnsclient.MaxCacheBytes
)

var (
	NewCache          = dnsclient.NewCache
	Key               = dnsclient.Key
	TTL               = dnsclient.TTL
	Exchange          = dnsclient.Exchange
	ErrCorrupt        = dnsclient.ErrCorrupt
	NegativeCacheable = dnsclient.NegativeCacheable
)

type LookupPlanReason = dnsclient.LookupPlanReason

var (
	NewTiers           = dnsclient.NewTiers
	NormalizeDomainKey = dnsclient.NormalizeDomainKey
	IsDomainMatch      = dnsclient.IsDomainMatch
	RemoveServers      = dnsclient.RemoveServers
)
