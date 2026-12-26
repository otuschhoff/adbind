package ldapproxy

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/netutil"
	"github.com/otuschhoff/ldap/v3"
)

type cacheOptions struct {
	enabled     bool
	negativeTTL time.Duration
	generation  uint64
	work        *netutil.Work
}

// CacheStats summarizes query-cache outcomes, storage, and in-flight work.
type CacheStats struct {
	Hits, ObjectHits, Misses, Shared, Bypasses, Fills, Invalidations uint64
	Storage                                                          ldapcache.QueryCacheStats
	Flights, Waiters                                                 int
}

// CacheSnapshot returns a point-in-time copy of query-cache metrics.
func (b *Backend) CacheSnapshot() CacheStats {
	if b == nil {
		return CacheStats{}
	}
	stats := CacheStats{
		Hits: b.cacheHits.Load(), ObjectHits: b.objectHits.Load(), Misses: b.cacheMisses.Load(),
		Shared: b.cacheShared.Load(), Bypasses: b.cacheBypasses.Load(), Fills: b.cacheFills.Load(),
	}
	if b.cache != nil {
		stats.Storage = b.cache.Stats()
		stats.Invalidations = stats.Storage.Invalidations
	}
	stats.Flights, stats.Waiters = b.cacheFlights.Snapshot()
	return stats
}

// InvalidateCache clears query and credential cache state for the backend.
func (b *Backend) InvalidateCache() {
	if b == nil {
		return
	}
	b.InvalidateCredentials()
	if b.cache != nil {
		b.cache.Clear()
	}
}

func cacheEligible(q Query) bool {
	if q.Page != nil || q.BaseDN == "" {
		return false
	}
	volatile := func(name string) bool {
		name = strings.ToLower(name)
		switch name {
		case "whenchanged", "usnchanged", "usncreated", "highestcommittedusn", "currenttime", "invocationid",
			"lastlogon", "lastlogontimestamp", "logoncount", "badpwdcount", "badpasswordtime", attrKeyLockoutTime, "pwdlastset",
			"msds-user-account-control-computed", "msds-userpasswordexpirytimecomputed":
			return true
		}
		return strings.HasPrefix(name, "tokengroups") || strings.Contains(name, ";")
	}
	if slices.ContainsFunc(q.Attributes, volatile) {
		return false
	}
	filter, rest, err := take(q.Filter)
	if err != nil || len(rest) != 0 {
		return false
	}
	nodes := 0
	return validateFilter(filter, 0, &nodes, func(name string) bool { return !volatile(name) }) == nil
}

func (b *Backend) cacheScope(options cacheOptions, user *authorization) ([32]byte, string, uint64, error) {
	generation := ""
	if b.cacheGeneration != nil {
		generation = b.cacheGeneration()
	}
	identity, generation, err := cacheAuthority(user, generation)
	if err != nil {
		return [32]byte{}, "", 0, err
	}
	revision := b.cacheState.QueryRevision()
	hasher := sha256.New()
	var numBuf [20]byte
	var nul [1]byte
	_, _ = io.WriteString(hasher, generation)
	_, _ = hasher.Write(nul[:])
	_, _ = hasher.Write(strconv.AppendUint(numBuf[:0], options.generation, 10))
	_, _ = hasher.Write(nul[:])
	_, _ = io.WriteString(hasher, identity)
	_, _ = hasher.Write(nul[:])
	_, _ = hasher.Write(strconv.AppendUint(numBuf[:0], revision, 10))
	var scope [32]byte
	hasher.Sum(scope[:0])
	return scope, generation, revision, nil
}

func cacheAuthority(user *authorization, generation string) (string, string, error) {
	if user == nil {
		return "trusted_local", generation, nil
	}
	if user.credential != nil {
		if !user.credential.valid() {
			return "", "", denied(ldapResultUnavail, "cached credential authority expired or invalidated")
		}
		match := user.credential.match
		return fmt.Sprintf("credential:%s:%x:%d", user.identity, match.token.key, match.token.id), match.pool, nil
	}
	authorized := false
	for _, session := range user.sessions {
		if session != nil && session.Current() && !session.IsMachine() && user.identity != "" && session.Identity() == user.identity {
			authorized = true
		}
	}
	if !authorized {
		return "", "", denied(ldapResultUnavail, "no current authenticated cache context")
	}
	return fmt.Sprintf("user:%s:%p", user.identity, user), generation, nil
}

func exactCacheKey(scope [32]byte, q Query) [32]byte {
	query := queryKey(q)
	var body [64]byte
	copy(body[:32], scope[:])
	copy(body[32:], query[:])
	return sha256.Sum256(body[:])
}

func objectPredicate(q Query) ([]string, func(*ldap.Entry) (bool, bool)) {
	if q.Scope != ldap.ScopeBaseObject {
		return nil, nil
	}
	filter, rest, err := take(q.Filter)
	if err != nil || len(rest) != 0 {
		return nil, nil
	}
	if filter.tag == berTagFilterPresent && strings.EqualFold(string(filter.data), "objectClass") {
		return nil, func(*ldap.Entry) (bool, bool) { return true, true }
	}
	if filter.tag != berTagFilterEq {
		return nil, nil
	}
	name, rest, err := expected(filter.data, berTagOctetString)
	value, rest, other := expected(rest, berTagOctetString)
	attribute := strings.ToLower(string(name))
	if err != nil || other != nil || len(rest) != 0 || attribute != "member" && attribute != "memberof" && attribute != attrKeyDistinguishedName {
		return nil, nil
	}
	expectedDN, err := ldap.ParseDN(string(value))
	if err != nil {
		return nil, nil
	}
	predicates := []string{attribute}
	if attribute == attrKeyDistinguishedName {
		predicates = nil
	}
	return predicates, matchObjectDN(attribute, expectedDN)
}

func matchObjectDN(attribute string, expectedDN *ldap.DN) func(*ldap.Entry) (bool, bool) {
	return func(entry *ldap.Entry) (bool, bool) {
		if entry == nil {
			return false, false
		}
		values := entry.GetRawAttributeValues(attribute)
		if attribute == attrKeyDistinguishedName {
			values = [][]byte{[]byte(entry.DN)}
		}
		match := false
		for _, value := range values {
			dn, err := ldap.ParseDN(string(value))
			if err != nil {
				return false, false
			}
			match = match || expectedDN.EqualFold(dn)
		}
		return match, true
	}
}

func (b *Backend) cacheLookup(scope, key [32]byte, q Query, negativeTTL time.Duration) (ldapcache.QuerySnapshot, bool) {
	if snapshot, ok := b.cache.Get(key); ok {
		b.cacheHits.Add(1)
		return snapshot, true
	}
	predicates, match := objectPredicate(q)
	if match != nil {
		if snapshot, ok := b.cache.Reuse(scope, q.BaseDN, q.Attributes, predicates, match, q.TypesOnly, negativeTTL); ok {
			b.objectHits.Add(1)
			return snapshot, true
		}
	}
	return ldapcache.QuerySnapshot{}, false
}

func cachedResult(appLogger *logging.Logger, snapshot ldapcache.QuerySnapshot) (*readResult, error) {
	if snapshot.Code != 0 {
		return nil, denied(snapshot.Code, "cached directory object not found")
	}
	return &readResult{logger: appLogger, result: ldapcache.CloneResult(snapshot.Result)}, nil
}

type cacheMiss struct {
	scope, key                  [32]byte
	generation                  string
	revision, directoryRevision uint64
}

func (b *Backend) cachedRead(ctx context.Context, q Query, user *authorization, pinned *readLease, options cacheOptions) (*readResult, error) {
	if !options.enabled || b.cache == nil || !cacheEligible(q) || pinned != nil {
		b.cacheBypasses.Add(1)
		return b.authorizedRead(ctx, q, user, pinned, options.work)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start cached LDAP read: %w", err)
	}
	scope, generation, directoryRevision, err := b.cacheScope(options, user)
	if err != nil {
		return nil, err
	}
	key := exactCacheKey(scope, q)
	if snapshot, ok := b.cacheLookup(scope, key, q, options.negativeTTL); ok {
		return b.checkedCachedResult(ctx, scope, options, user, snapshot)
	}
	revision := b.cache.Revision()
	b.cacheMisses.Add(1)
	var fk [40]byte
	copy(fk[:32], key[:])
	binary.BigEndian.PutUint64(fk[32:], revision)
	flightKey := string(fk[:])
	miss := cacheMiss{scope: scope, key: key, generation: generation, revision: revision, directoryRevision: directoryRevision}
	value, err, shared := b.cacheFlights.Do(ctx, flightKey, func(worker context.Context) (any, error) {
		return b.fillCacheMiss(worker, q, user, options, miss)
	})
	if shared {
		b.cacheShared.Add(1)
	}
	if err != nil {
		return nil, fmt.Errorf("resolve LDAP query cache miss: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("finish cached LDAP read: %w", err)
	}
	snapshot, ok := value.(ldapcache.QuerySnapshot)
	if !ok {
		return nil, errors.New("directory query flight returned invalid snapshot")
	}
	return b.checkedCachedResult(ctx, scope, options, user, snapshot)
}

func (b *Backend) fillCacheMiss(worker context.Context, q Query, user *authorization, options cacheOptions, miss cacheMiss) (any, error) {
	if snapshot, ok := b.cacheLookup(miss.scope, miss.key, q, options.negativeTTL); ok {
		return snapshot, nil
	}
	if options.work != nil {
		if !options.work.Acquire(searchCredit) {
			return nil, denied(ldapResultBusy, "directory lookup admission limit exceeded")
		}
		defer options.work.Release(searchCredit)
	}
	const maxCacheFillTimeout = 5 * time.Second
	worker, cancel := context.WithTimeout(worker, min(maxCacheFillTimeout, time.Duration(q.Time)*time.Second))
	defer cancel()
	started := b.cacheNow()
	read, readErr := b.authorizedRead(worker, q, user, nil, options.work)
	snapshot := ldapcache.QuerySnapshot{Result: &ldap.SearchResult{}, Projection: q.Attributes, Reusable: !q.TypesOnly, ObservedAt: started}
	if readErr != nil {
		if !ldap.IsErrorWithCode(readErr, ldap.LDAPResultNoSuchObject) {
			return nil, readErr
		}
		snapshot.Code = ldap.LDAPResultNoSuchObject
		snapshot.Reusable = false
		snapshot.MissingDN = q.BaseDN
		return b.storeCacheMiss(worker, user, options, miss, snapshot, options.negativeTTL)
	}

	defer read.close()
	snapshot.Result = read.result
	ttl := b.cacheTTL
	if len(read.result.Entries) == 0 {
		ttl = options.negativeTTL
		predicates, match := objectPredicate(q)
		if match != nil && len(predicates) == 0 && len(q.Filter) > 0 && q.Filter[0] == berTagFilterPresent {
			snapshot.MissingDN = q.BaseDN
		}
	}
	if _, encodeErr := searchResult(maxLDAPInt32, read.result, nil); encodeErr != nil {
		snapshot.Revision = miss.revision
		return snapshot, nil
	}
	return b.storeCacheMiss(worker, user, options, miss, snapshot, ttl)
}

func (b *Backend) storeCacheMiss(worker context.Context, user *authorization, options cacheOptions, miss cacheMiss, snapshot ldapcache.QuerySnapshot, ttl time.Duration) (any, error) {
	if workerErr := worker.Err(); workerErr != nil {
		return nil, fmt.Errorf("fill LDAP query cache: %w", workerErr)
	}
	current, currentGeneration, currentDirectoryRevision, scopeErr := b.cacheScope(options, user)
	if scopeErr != nil || current != miss.scope || currentGeneration != miss.generation {
		b.logger.Warnf("[LDAP-PROXY] Directory lookup invalidated: pool_changed=%t directory_revision=%d->%d policy_generation=%d authority_invalid=%t",
			currentGeneration != miss.generation, miss.directoryRevision, currentDirectoryRevision, options.generation, scopeErr != nil)
		return nil, denied(ldapResultUnavail, "directory cache generation changed during lookup")
	}
	inserted, currentRevision, putErr := b.cache.Put(miss.key, miss.scope, snapshot, ttl-b.cacheNow().Sub(snapshot.ObservedAt), miss.revision)
	if putErr != nil {
		return nil, fmt.Errorf("store bounded directory query: %w", putErr)
	}
	if inserted {
		b.cacheFills.Add(1)
	}
	snapshot.Revision = currentRevision
	return snapshot, nil
}

func (b *Backend) checkedCachedResult(ctx context.Context, scope [32]byte, options cacheOptions, user *authorization, snapshot ldapcache.QuerySnapshot) (*readResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("validate cached LDAP result: %w", err)
	}
	current, _, _, err := b.cacheScope(options, user)
	if err != nil || current != scope || b.cache.Revision() != snapshot.Revision {
		return nil, denied(ldapResultUnavail, "directory cache context changed")
	}
	return cachedResult(b.logger, snapshot)
}

func (b *Backend) configureCache(policy ldapcache.Policy, now func() time.Time) error {
	policy, err := ldapcache.NormalizePolicy(policy)
	if err != nil {
		return fmt.Errorf("normalize ldap proxy cache policy: %w", err)
	}
	cache, err := ldapcache.NewQueryCache(policy, now)
	if err != nil {
		return fmt.Errorf("initialize ldap proxy query cache: %w", err)
	}
	if now == nil {
		now = time.Now
	}
	b.cache, b.cacheNow, b.cacheTTL = cache, now, policy.TTL
	return nil
}
