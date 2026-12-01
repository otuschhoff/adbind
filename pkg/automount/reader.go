package automount

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/config"
)

// CycleTimeout caps the directory snapshot cycle, including lease acquisition
// and the consecutive scans used to check stability.
const CycleTimeout = 120 * time.Second

// Read errors distinguish unusable machine leases, invalid paging, unstable
// scans, and an overlapping read on the same reader.
var (
	ErrSession  = errors.New("automount protected machine session is unavailable or obsolete")
	ErrPaging   = errors.New("automount LDAP paging is incomplete or invalid")
	ErrUnstable = errors.New("automount directory changed during consecutive scans")
	ErrBusy     = errors.New("automount snapshot read is already in progress")
)

// Session is one leased, positively authenticated protected machine connection.
// Current must become false on connection or credential-generation retirement.
type Session interface {
	machineLease
	Search(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error)
	Close()
}

type machineLease interface {
	DC() string
	Identity() string
	IsMachine() bool
	Current() bool
}

// BorrowSession obtains a protected machine lease for one read cycle. The
// reader closes any non-nil session it receives.
type BorrowSession func(context.Context) (Session, error)

// Reader obtains complete, stable snapshots using a single protected lease per
// read. It also retains the evidence needed to confirm removals across cycles.
type Reader struct {
	policy     config.EffectiveAutomountSync
	sourceHash [32]byte
	pageSize   uint32
	borrow     BorrowSession
	active     atomic.Bool
	sequence   atomic.Uint64
	removals   removalEvidence
	maxObjects int
	maxBytes   int
}

// NewReader freezes the source policy. Reuse it across scheduled cycles, but
// recreate it when replacing the protected generation or directory source.
func NewReader(cfg *config.Config, borrow BorrowSession) (*Reader, error) {
	if cfg == nil || borrow == nil {
		return nil, errors.New("automount reader requires policy and a protected session provider")
	}
	cfg = cfg.Snapshot()
	if cfg == nil {
		return nil, errors.New("automount reader requires a configuration snapshot")
	}
	if err := cfg.ValidatePlan(); err != nil {
		return nil, fmt.Errorf("validate automount reader configuration: %w", err)
	}
	policy, err := cfg.EffectiveAutomountSync()
	if err != nil {
		return nil, fmt.Errorf("resolve automount reader policy: %w", err)
	}
	if !policy.Enabled {
		return nil, errors.New("automount reader requires enabled policy")
	}
	if policy.PageSize < 1 || policy.PageSize > 1000 {
		return nil, errors.New("automount reader page size must be between 1 and 1000")
	}
	body, err := json.Marshal(struct {
		Domain string
		Policy config.EffectiveAutomountSync
	}{cfg.Domain.DNSDomain, policy})
	if err != nil {
		return nil, &operationError{"encode automount source policy for hashing", err}
	}
	return &Reader{
		policy: policy, sourceHash: sha256.Sum256(body), pageSize: uint32(policy.PageSize), borrow: borrow,
		maxObjects: MaxObjects, maxBytes: MaxSnapshotBytes,
	}, nil
}

// Read never returns a partial snapshot. A connection loss ends this cycle;
// another Read must acquire a new lease and start with an empty paging cookie.
func (r *Reader) Read(ctx context.Context) (_ *Snapshot, err error) {
	if r == nil {
		return nil, errors.New("automount read requires reader and context")
	}
	defer func() {
		if err != nil {
			r.ResetRemovalEvidence()
		}
	}()
	if ctx == nil {
		return nil, errors.New("automount read requires reader and context")
	}
	r.removals.mu.Lock()
	if !r.active.CompareAndSwap(false, true) {
		r.removals.mu.Unlock()
		return nil, ErrBusy
	}
	sequence := r.sequence.Add(1)
	r.removals.mu.Unlock()
	defer r.active.Store(false)
	ctx, cancel := context.WithTimeout(ctx, CycleTimeout)
	defer cancel()
	if contextErr := ctx.Err(); contextErr != nil {
		return nil, fmt.Errorf("begin automount snapshot read: %w", contextErr)
	}
	session, err := r.borrow(ctx)
	if err != nil {
		if session != nil {
			session.Close()
		}
		return nil, &operationError{"borrow automount machine session", err}
	}
	if session == nil {
		return nil, ErrSession
	}
	defer session.Close()
	return r.readStable(ctx, session, sequence)
}

func (r *Reader) readStable(ctx context.Context, session Session, sequence uint64) (*Snapshot, error) {
	dc, identity := session.DC(), session.Identity()
	current := func() bool {
		return session.IsMachine() && session.Current() && dc != "" && identity != "" && session.DC() == dc && session.Identity() == identity
	}
	if !current() {
		return nil, ErrSession
	}
	var previous *Snapshot
	for scan := 0; scan < 4; scan++ {
		next, err := r.scan(ctx, session, current)
		if err != nil {
			return nil, err
		}
		if previous != nil && previous.Hash == next.Hash {
			if err := ctx.Err(); err != nil {
				return nil, fmt.Errorf("return stable automount snapshot: %w", err)
			}
			if !current() {
				return nil, ErrSession
			}
			next.SourceHash, next.DC, next.Identity = r.sourceHash, dc, identity
			next.origin, next.sequence = r, sequence
			return next, nil
		}
		previous = next
	}
	return nil, ErrUnstable
}

func snapshotAttributes() []string {
	return []string{
		"objectClass", schema.AttrObjectGUID, "uSNChanged", "automountMapName", "automountKey",
		"automountInformation", "ou", "cn", "nisMapName", "nisMapEntry",
	}
}

const snapshotFilter = "(|(objectClass=automountMap)(objectClass=automount)(objectClass=nisMap)(objectClass=nisObject))"

func (r *Reader) scan(ctx context.Context, session Session, current func() bool) (*Snapshot, error) {
	search := snapshotSearch{session: session, current: current}
	budget := 0
	root, err := r.readSnapshotBase(ctx, search, &budget)
	if err != nil {
		return nil, err
	}
	entries, err := r.readSnapshotPages(ctx, search, &budget)
	if err != nil {
		return nil, err
	}
	return decodeSnapshotContext(ctx, r.policy, root, entries)
}

type snapshotSearch struct {
	session Session
	current func() bool
}

func (s snapshotSearch) search(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("begin automount LDAP search: %w", err)
	}
	if !s.current() {
		return nil, ErrSession
	}
	result, err := s.session.Search(ctx, request)
	if err != nil {
		return nil, &operationError{"automount LDAP search", err}
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("finish automount LDAP search: %w", err)
	}
	if !s.current() {
		return nil, ErrSession
	}
	if result == nil || len(result.Referrals) != 0 {
		return nil, fmt.Errorf("%w: missing result or referral", ErrPaging)
	}
	return result, nil
}

func (r *Reader) readSnapshotBase(ctx context.Context, search snapshotSearch, budget *int) (*ldap.Entry, error) {
	root, err := search.search(ctx, ldap.NewSearchRequest(r.policy.BaseDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 0, false,
		"(objectClass=*)", []string{"objectClass", schema.AttrObjectGUID, "uSNChanged"}, nil))
	if err != nil {
		return nil, err
	}
	if len(root.Entries) != 1 || len(root.Controls) != 0 {
		return nil, fmt.Errorf("%w: selected OU is missing or ambiguous", ErrSchema)
	}
	// Validate the OU before accepting any subordinate search.
	ou, err := record(root.Entries[0], budget)
	if err != nil {
		return nil, err
	}
	if *budget > r.maxBytes {
		return nil, ErrLimit
	}
	base, parseErr := ldap.ParseDN(r.policy.BaseDN)
	semantic, classErr := ou.semanticClass()
	if parseErr != nil || classErr != nil || semantic != "" || !ou.hasClass("organizationalunit") || !ou.dn.EqualFold(base) {
		return nil, fmt.Errorf("%w: selected base is not an OU", ErrSchema)
	}
	if err := ou.identity(); err != nil {
		return nil, err
	}
	return root.Entries[0], nil
}

func (r *Reader) readSnapshotPages(ctx context.Context, search snapshotSearch, budget *int) ([]*ldap.Entry, error) {
	var entries []*ldap.Entry
	var cookie []byte
	cookies := make(map[[32]byte]bool)
	for page := 0; page <= r.maxObjects; page++ {
		control := ldap.NewControlPaging(r.pageSize)
		control.Cookie = bytes.Clone(cookie)
		request := ldap.NewSearchRequest(r.policy.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, r.maxObjects+1, 0, false,
			snapshotFilter, snapshotAttributes(), []ldap.Control{control})
		result, err := search.search(ctx, request)
		if err != nil {
			return nil, err
		}
		paging, err := r.checkSnapshotPage(result, len(entries), budget)
		if err != nil {
			return nil, err
		}
		entries = append(entries, result.Entries...)
		if len(paging.Cookie) == 0 {
			return entries, nil
		}
		cookieHash := sha256.Sum256(paging.Cookie)
		if len(result.Entries) == 0 || cookies[cookieHash] {
			return nil, ErrPaging
		}
		cookie = bytes.Clone(paging.Cookie)
		cookies[cookieHash] = true
	}
	return nil, ErrLimit
}

func (r *Reader) checkSnapshotPage(result *ldap.SearchResult, prior int, budget *int) (*ldap.ControlPaging, error) {
	if len(result.Controls) != 1 {
		return nil, ErrPaging
	}
	paging, ok := result.Controls[0].(*ldap.ControlPaging)
	if !ok || paging == nil || len(paging.Cookie) > 4096 || len(result.Entries) > int(r.pageSize) {
		return nil, ErrPaging
	}
	if prior+len(result.Entries) > r.maxObjects {
		return nil, ErrLimit
	}
	for _, entry := range result.Entries {
		if _, err := record(entry, budget); err != nil {
			return nil, err
		}
		if *budget > r.maxBytes {
			return nil, ErrLimit
		}
	}
	return paging, nil
}

type removalEvidence struct {
	mu       sync.Mutex
	hash     [32]byte
	observed uint64
	pending  bool
}

func (e *removalEvidence) clear() {
	e.pending, e.hash = false, [32]byte{}
}
