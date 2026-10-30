// Package dns bridges the application's legacy wire-cache and resolver APIs.
// SDK feature packages use the private implementation directly.
package dns

import "github.com/otuschhoff/adbind/ad/internal/dnsclient"

type Cache = dnsclient.Cache
type Entry = dnsclient.Entry
type CacheOptions = dnsclient.CacheOptions
type Store = dnsclient.Store
type Resolver = dnsclient.Resolver
type Dial = dnsclient.Dial

const (
	Prefix                 = dnsclient.Prefix
	DefaultCacheMaxEntries = dnsclient.DefaultCacheMaxEntries
	DefaultCacheMaxBytes   = dnsclient.DefaultCacheMaxBytes
	MinCacheEntries        = dnsclient.MinCacheEntries
	MaxCacheEntries        = dnsclient.MaxCacheEntries
	MinCacheBytes          = dnsclient.MinCacheBytes
	MaxCacheBytes          = dnsclient.MaxCacheBytes
)

var NewCache = dnsclient.NewCache
var Key = dnsclient.Key
var TTL = dnsclient.TTL
var Exchange = dnsclient.Exchange
var ErrCorrupt = dnsclient.ErrCorrupt
var NegativeCacheable = dnsclient.NegativeCacheable

type LookupPlanReason = dnsclient.LookupPlanReason

var NewTiers = dnsclient.NewTiers
var NormalizeDomainKey = dnsclient.NormalizeDomainKey
var IsDomainMatch = dnsclient.IsDomainMatch
var RemoveServers = dnsclient.RemoveServers
