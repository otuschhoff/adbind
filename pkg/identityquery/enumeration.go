package identityquery

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

// EnumerationAccounting tracks live leases across query generations in one runtime.
type EnumerationAccounting struct {
	leases atomic.Int64
	bytes  atomic.Int64
}

func (a *EnumerationAccounting) account(leases, bytes int64) {
	if a != nil {
		a.leases.Add(leases)
		a.bytes.Add(bytes)
	}
}

// EnumerationStats reports the number of live enumeration leases and their
// total accounted bytes, including per-record overhead.
type EnumerationStats struct {
	Leases int64 `json:"leases"`
	Bytes  int64 `json:"bytes"`
}

// Usage reads the lease and byte counters independently.
func (a *EnumerationAccounting) Usage() EnumerationStats {
	if a == nil {
		return EnumerationStats{}
	}
	return EnumerationStats{Leases: a.leases.Load(), Bytes: a.bytes.Load()}
}

// Enumeration limits bound snapshot records, accounted bytes, and lease lifetime.
const (
	EnumerationMaxRecords     = 4096
	EnumerationMaxBytes       = 512 << 10
	EnumerationTTL            = 30 * time.Second
	enumerationRecordOverhead = 64
)

// CompleteInventory must certify a complete authoritative search, not a scan
// of currently resident cache objects or a name-only summary index.
type CompleteInventory interface {
	CompletePOSIXUsers() ([]*ldapattr.UserInfo, error)
	CompletePOSIXGroups() ([]*ldapattr.GroupInfo, error)
}

// EnumerationRecord contains the payload and optional extra bytes for one
// projected entry. Both count toward the page's byte budget.
type EnumerationRecord struct {
	Data, Extra []byte
}

// EnumerationEncoder projects a POSIX inventory into records. Exactly one of
// User and Group must be set to select the inventory.
type EnumerationEncoder struct {
	User  func(context.Context, *ldapattr.UserInfo) (EnumerationRecord, error)
	Group func(context.Context, *ldapattr.GroupInfo) (EnumerationRecord, error)
}

// Enumeration owns a bounded immutable projection, never a backend or a
// generation borrow. Every page revalidates its owner and source checkpoint.
type Enumeration struct {
	mu            sync.Mutex
	accounting    *EnumerationAccounting
	owner         context.Context
	records       []EnumerationRecord
	offset, bytes int
	checks        []func(context.Context) error
	expires       time.Time
	closed        bool
	timer         *time.Timer
	stop          func() bool
}

// Enumerate builds a detached, expiring snapshot of the complete POSIX user
// or group inventory in UID or GID order. Every scope must provide a durable
// checkpoint. No lease is returned if coverage cannot be certified or the
// snapshot exceeds its record or byte budget.
func (s *Service) Enumerate(ctx context.Context, encoder EnumerationEncoder) (*Enumeration, error) {
	if s == nil || s.lifetime == nil || len(s.scopes) == 0 {
		return nil, failure(Unavailable, errors.New("enumeration owner is not initialized"))
	}
	if err := s.lifetime.Err(); err != nil {
		return nil, failure(Busy, errors.New("enumeration owner is retired"))
	}
	if (encoder.User == nil) == (encoder.Group == nil) {
		return nil, failure(InvalidRequest, errors.New("exactly one enumeration encoder is required"))
	}
	var records []EnumerationRecord
	var checks []func(context.Context) error
	size := 0
	add := func(record EnumerationRecord, err error) error {
		if err != nil {
			return err
		}
		return appendEnumerationRecord(&records, &size, record)
	}
	err := s.Atomic(ctx, func(ctx context.Context) error {
		records, checks, size = nil, nil, 0
		var err error
		checks, err = s.enumerationChecks(ctx)
		if err != nil {
			return err
		}
		if err := s.encodeEnumeration(ctx, encoder, add); err != nil {
			return err
		}
		return checkEnumerationSources(ctx, checks)
	})
	if code := CodeOf(err); code == NotFound || code == EnumerationEnd {
		return nil, failure(Unavailable, errors.New("complete inventory source did not certify coverage"))
	}
	if err != nil {
		return nil, err
	}
	if s.lifetime.Err() != nil {
		return nil, failure(Busy, errors.New("enumeration generation retired during snapshot"))
	}
	return s.newEnumeration(records, size, checks), nil
}

func (s *Service) newEnumeration(records []EnumerationRecord, size int, checks []func(context.Context) error) *Enumeration {
	e := &Enumeration{
		owner: s.lifetime, accounting: s.enumeration, records: records,
		bytes: size, checks: checks, expires: time.Now().Add(EnumerationTTL),
	}
	e.accounting.account(1, int64(size))
	e.mu.Lock()
	e.timer = time.AfterFunc(EnumerationTTL, e.Close)
	e.stop = context.AfterFunc(s.lifetime, e.Close)
	e.mu.Unlock()
	return e
}

func appendEnumerationRecord(records *[]EnumerationRecord, size *int, record EnumerationRecord) error {
	n := len(record.Data) + len(record.Extra) + enumerationRecordOverhead
	if n > EnumerationMaxBytes-*size || len(*records) >= EnumerationMaxRecords {
		return failure(TooLarge, errors.New("enumeration exceeds snapshot budget"))
	}
	*size += n
	record.Data, record.Extra = bytes.Clone(record.Data), bytes.Clone(record.Extra)
	*records = append(*records, record)
	return nil
}

func checkEnumerationSources(ctx context.Context, checks []func(context.Context) error) error {
	for _, check := range checks {
		if err := check(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) enumerationChecks(ctx context.Context) ([]func(context.Context) error, error) {
	checks := make([]func(context.Context) error, 0, len(s.scopes))
	for _, scope := range s.scopes {
		if scope.Checkpoint == nil {
			return nil, failure(Unsupported, errors.New("enumeration source has no durable checkpoint"))
		}
		check, err := scope.Checkpoint(ctx)
		if err != nil {
			return nil, err
		}
		if check == nil {
			return nil, failure(Unavailable, errors.New("enumeration checkpoint is unavailable"))
		}
		checks = append(checks, check)
	}
	return checks, nil
}

func (s *Service) encodeEnumeration(ctx context.Context, encoder EnumerationEncoder, add func(EnumerationRecord, error) error) error {
	if encoder.User != nil {
		users, err := s.users(ctx, true, true)
		if err != nil {
			return err
		}
		slices.SortFunc(users, func(a, b *ldapattr.UserInfo) int { return cmp.Compare(a.UID, b.UID) })
		return encodeEnumerationRecords(ctx, users, encoder.User, add)
	}
	groups, err := s.groups(ctx, true, true)
	if err != nil {
		return err
	}
	slices.SortFunc(groups, func(a, b *ldapattr.GroupInfo) int { return cmp.Compare(a.GID, b.GID) })
	return encodeEnumerationRecords(ctx, groups, encoder.Group, add)
}

func encodeEnumerationRecords[T any](ctx context.Context, values []T, encode func(context.Context, T) (EnumerationRecord, error), add func(EnumerationRecord, error) error) error {
	for _, value := range values {
		// Check cancellation before each record so large enumerations abort
		// promptly instead of continuing to encode remaining entries.
		if err := ctx.Err(); err != nil {
			return classified(err)
		}
		if err := add(encode(ctx, value)); err != nil {
			return err
		}
	}
	return nil
}

// Close releases the snapshot and its accounting. It is safe to call on a nil
// lease or to call repeatedly on a lease returned by the service.
func (e *Enumeration) Close() {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.close()
}

func (e *Enumeration) close() {
	if e.closed {
		return
	}
	e.accounting.account(-1, -int64(e.bytes))
	e.accounting = nil
	e.closed = true
	e.records, e.checks, e.owner = nil, nil, nil
	e.bytes, e.offset = 0, 0
	if e.timer != nil {
		e.timer.Stop()
	}
	if e.stop != nil {
		e.stop()
	}
}

// AccountedBytes reports the retained snapshot size, including per-record
// overhead, or zero after the lease closes.
func (e *Enumeration) AccountedBytes() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bytes
}

// Page advances only on a complete valid page. EOF is distinct from invalid,
// expired, retired or oversized enumeration.
func (e *Enumeration) Page(ctx context.Context, owner *Service, count uint32, maxBytes int) ([]EnumerationRecord, error) {
	return e.page(ctx, owner, nil, count, maxBytes)
}

// PageAt serves the client's explicit index without inventing a server cursor.
func (e *Enumeration) PageAt(ctx context.Context, owner *Service, index uint32, count uint32, maxBytes int) ([]EnumerationRecord, error) {
	return e.page(ctx, owner, &index, count, maxBytes)
}

func (e *Enumeration) page(ctx context.Context, owner *Service, index *uint32, count uint32, maxBytes int) ([]EnumerationRecord, error) {
	if e == nil {
		return nil, failure(Busy, errors.New("enumeration lease is nil; reset required"))
	}
	if ctx == nil {
		return nil, failure(InvalidRequest, errors.New("enumeration context is required"))
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		e.close()
		return nil, classified(err)
	}
	if count == 0 || maxBytes <= 0 {
		return nil, failure(InvalidRequest, errors.New("enumeration page budget must be positive"))
	}
	// Guard e.owner == nil explicitly so a zero-value &Enumeration{} paired with
	// a zero-value &Service{} (where owner.lifetime == nil == e.owner) cannot
	// panic on e.owner.Err().
	if e.closed || e.owner == nil || owner == nil || owner.lifetime != e.owner || !time.Now().Before(e.expires) || e.owner.Err() != nil {
		e.close()
		return nil, failure(Busy, errors.New("enumeration expired or generation retired; reset required"))
	}
	if err := checkEnumerationSources(ctx, e.checks); err != nil {
		e.close()
		return nil, classified(err)
	}
	start := e.pageStart(index)
	if start == len(e.records) {
		return nil, failure(EnumerationEnd, errors.New("enumeration exhausted"))
	}
	end := e.pageEnd(start, count, maxBytes)
	if end == start {
		e.close()
		return nil, failure(TooLarge, errors.New("enumeration record exceeds packet budget"))
	}
	result := make([]EnumerationRecord, end-start)
	for i, record := range e.records[start:end] {
		result[i] = EnumerationRecord{Data: bytes.Clone(record.Data), Extra: bytes.Clone(record.Extra)}
	}
	if err := checkEnumerationSources(ctx, e.checks); err != nil {
		e.close()
		return nil, classified(err)
	}
	if err := ctx.Err(); err != nil {
		e.close()
		return nil, classified(err)
	}
	if e.owner.Err() != nil {
		e.close()
		return nil, failure(Busy, errors.New("enumeration generation retired"))
	}
	if index == nil {
		e.offset = end
	}
	return result, nil
}

func (e *Enumeration) pageStart(index *uint32) int {
	if index == nil {
		return e.offset
	}
	if uint64(*index) >= uint64(len(e.records)) {
		return len(e.records)
	}
	return int(*index)
}

func (e *Enumeration) pageEnd(start int, count uint32, maxBytes int) int {
	end, size := start, 0
	for end < len(e.records) && int64(end-start) < int64(count) {
		record := e.records[end]
		n := len(record.Data) + len(record.Extra)
		if n > maxBytes-size {
			break
		}
		size += n
		end++
	}
	return end
}

type enumerationCursor struct {
	lease  *Enumeration
	failed bool
}

// EnumerationSession is owned by one serial connection worker. Passwd and
// group positions are independent, including implicit initial enumeration.
type EnumerationSession struct {
	users, groups enumerationCursor
	databases     [databaseKindCount]enumerationCursor
}

func (s *EnumerationSession) cursor(users bool) *enumerationCursor {
	if users {
		return &s.users
	}
	return &s.groups
}

// End releases the user cursor (users is true) or group cursor (users is false)
// and allows the next request for that cursor to start a new enumeration.
func (s *EnumerationSession) End(users bool) {
	if s == nil {
		return
	}
	cursor := s.cursor(users)
	cursor.lease.Close()
	*cursor = enumerationCursor{}
}

// Fail releases the selected user or group cursor and puts it in the failed
// state. Next returns Busy for that cursor until it is reset or cleared.
func (s *EnumerationSession) Fail(users bool) {
	if s == nil {
		return
	}
	cursor := s.cursor(users)
	cursor.lease.Close()
	*cursor = enumerationCursor{failed: true}
}

// Close releases all POSIX and NSS leases and clears all cursor state.
func (s *EnumerationSession) Close() {
	if s == nil {
		return
	}
	s.End(true)
	s.End(false)
	for kind := range s.databases {
		cursor := &s.databases[kind]
		cursor.lease.Close()
		*cursor = enumerationCursor{}
	}
}

// EndDatabase releases and clears the cursor for kind so the next request can
// start a new enumeration. An unknown kind returns InvalidRequest.
func (s *EnumerationSession) EndDatabase(kind DatabaseKind) error {
	if s == nil || int(kind) >= len(s.databases) {
		return failure(InvalidRequest, errors.New("unknown database cursor"))
	}
	cursor := &s.databases[kind]
	cursor.lease.Close()
	*cursor = enumerationCursor{}
	return nil
}

// FailDatabase releases the cursor for kind and marks it failed so that
// NextDatabase returns Busy until reset or cleared. An unknown kind returns
// InvalidRequest.
func (s *EnumerationSession) FailDatabase(kind DatabaseKind) error {
	if s == nil || int(kind) >= len(s.databases) {
		return failure(InvalidRequest, errors.New("unknown database cursor"))
	}
	cursor := &s.databases[kind]
	cursor.lease.Close()
	*cursor = enumerationCursor{failed: true}
	return nil
}

// ResetDatabase replaces the cursor for kind with a fresh enumeration from
// owner. For a valid kind, a failed replacement leaves the cursor failed.
func (s *EnumerationSession) ResetDatabase(ctx context.Context, owner *Service, kind DatabaseKind, encoder DatabaseEncoder) error {
	if err := s.FailDatabase(kind); err != nil {
		return err
	}
	lease, err := owner.EnumerateDatabase(ctx, kind, encoder)
	if err != nil {
		return err
	}
	s.databases[kind] = enumerationCursor{lease: lease}
	return nil
}

// NextDatabase returns the next page for kind, starting an enumeration if the
// cursor is unset. EnumerationEnd preserves the cursor; other page errors
// leave it failed.
func (s *EnumerationSession) NextDatabase(ctx context.Context, owner *Service, kind DatabaseKind, encoder DatabaseEncoder, count uint32, maxBytes int) ([]EnumerationRecord, error) {
	if s == nil || int(kind) >= len(s.databases) || count == 0 {
		return nil, failure(InvalidRequest, errors.New("invalid database page request"))
	}
	cursor := &s.databases[kind]
	if cursor.failed {
		return nil, failure(Busy, errors.New("database enumeration reset required"))
	}
	if cursor.lease == nil {
		if err := s.ResetDatabase(ctx, owner, kind, encoder); err != nil {
			return nil, err
		}
	}
	records, err := cursor.lease.Page(ctx, owner, count, maxBytes)
	if err != nil && CodeOf(err) != EnumerationEnd {
		err = errors.Join(err, s.FailDatabase(kind))
	}
	return records, err
}

// Reset replaces the user cursor if encoder.User is set and the group cursor
// otherwise. If snapshot creation fails, the selected cursor remains failed.
func (s *EnumerationSession) Reset(ctx context.Context, owner *Service, encoder EnumerationEncoder) error {
	if s == nil {
		return failure(InvalidRequest, errors.New("enumeration session is nil"))
	}
	cursor := s.cursor(encoder.User != nil)
	cursor.lease.Close()
	*cursor = enumerationCursor{failed: true}
	lease, err := owner.Enumerate(ctx, encoder)
	if err != nil {
		return err
	}
	*cursor = enumerationCursor{lease: lease}
	return nil
}

// Next returns the next POSIX page, selecting the user cursor if encoder.User
// is set and the group cursor otherwise. An unset cursor starts an enumeration.
// EnumerationEnd preserves the cursor; other page errors leave it failed.
func (s *EnumerationSession) Next(ctx context.Context, owner *Service, encoder EnumerationEncoder, count uint32, maxBytes int) ([]EnumerationRecord, error) {
	if s == nil || count == 0 {
		return nil, failure(InvalidRequest, errors.New("zero enumeration page size"))
	}
	cursor := s.cursor(encoder.User != nil)
	if cursor.failed {
		return nil, failure(Busy, errors.New("enumeration reset required"))
	}
	if cursor.lease == nil {
		if err := s.Reset(ctx, owner, encoder); err != nil {
			return nil, err
		}
	}
	records, err := cursor.lease.Page(ctx, owner, count, maxBytes)
	if err != nil && CodeOf(err) != EnumerationEnd {
		cursor.lease.Close()
		cursor.failed = true
	}
	return records, err
}
