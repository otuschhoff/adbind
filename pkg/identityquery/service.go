package identityquery

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/otuschhoff/adbind/pkg/automountmap"
	"github.com/otuschhoff/adbind/pkg/certmapping"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/netgroup"
	"github.com/otuschhoff/adbind/pkg/nssdb"
	"github.com/otuschhoff/adbind/pkg/sshkeys"
	"github.com/otuschhoff/adbind/pkg/subidranges"
	"github.com/otuschhoff/adbind/pkg/sudorules"
)

// Backend is a request-scoped read owner. Authentication is deliberately absent.
type Backend interface {
	accountReaders
	sidReaders
	idMappings
	domainReaders
	inventoryReaders
}

type accountReaders interface {
	GetUserByName(string) (*ldapattr.UserInfo, error)
	GetUserByUID(uint32) (*ldapattr.UserInfo, error)
	GetGroupByName(string) (*ldapattr.GroupInfo, error)
	GetGroupByGID(uint32) (*ldapattr.GroupInfo, error)
	GetUserGroups(string) ([]uint32, error)
}

type sidReaders interface {
	GetUserBySID(string) (*ldapattr.UserInfo, error)
	LookupName(string) (string, int, error)
	LookupSID(string) (string, int, error)
	GetUserSIDsBySID(string) ([]string, error)
	GetUserAliasSIDsBySID(string) ([]string, error)
}

type idMappings interface {
	SIDToUID(string) (uint32, error)
	SIDToGID(string) (uint32, error)
	UIDToSID(uint32) (string, error)
	GIDToSID(uint32) (string, error)
	ResolveMemberName(string) (string, error)
}

type domainReaders interface {
	GetNetbiosName() (string, error)
	GetDomainSID() (string, error)
	GetComputerSID(string) (string, error)
}

type inventoryReaders interface {
	ListUsers() ([]*ldapattr.UserInfo, error)
	ListGroups() ([]*ldapattr.GroupInfo, error)
	ListPOSIXUsers() ([]*ldapattr.UserInfo, error)
	ListPOSIXGroups() ([]*ldapattr.GroupInfo, error)
}

// Scope supplies the query backends and domain aliases for one directory domain.
// Open binds both reads and the freshness fence to the supplied context.
type Scope struct {
	DNSName            string
	Aliases            []string
	ComputerName       string
	Primary            bool
	Open               func(context.Context) (Backend, func() error)
	Checkpoint         func(context.Context) (func(context.Context) error, error)
	Netgroups          func(context.Context, string) ([]netgroup.Triple, error)
	Services           func(context.Context) ([]nssdb.Service, error)
	Hosts              func(context.Context) ([]nssdb.Host, error)
	Networks           func(context.Context) ([]nssdb.Network, error)
	DatabaseCheckpoint func(context.Context) (func(context.Context) error, error)
	Automount          func(context.Context) ([]automountmap.Map, error)
	SSHUsers           func(context.Context) ([]sshkeys.Record, error)
	SSHHosts           func(context.Context) ([]sshkeys.Record, error)
	Sudo               func(context.Context) ([]sudorules.Rule, error)
	SubIDs             func(context.Context) ([]subidranges.Record, error)
	Certificates       func(context.Context) ([]certmapping.Record, error)
}

// Service resolves identities and directory data across configured scopes.
// Each service owns a query generation that can be retired.
type Service struct {
	enumeration *EnumerationAccounting
	scopes      []Scope
	// allScopes holds the immutable [0..len(scopes)-1] index table shared by
	// unqualified lookups and single-scope sub-slices to avoid per-query heap
	// allocations on the hot path.
	allScopes []int
	aliases   map[string]int
	lifetime  context.Context
	retire    context.CancelFunc
}

// New creates a query generation without opening any backends. It requires at
// least one valid scope and rejects cross-domain alias collisions and multiple
// primary scopes.
func New(scopes []Scope) (*Service, error) {
	return NewWithEnumeration(scopes, nil)
}

// NewWithEnumeration shares lease accounting with the runtime's other generations.
// If accounting is nil, the generation owns its own accounting.
func NewWithEnumeration(scopes []Scope, accounting *EnumerationAccounting) (*Service, error) {
	if len(scopes) == 0 {
		return nil, failure(InvalidRequest, errors.New("at least one query domain is required"))
	}
	if accounting == nil {
		accounting = new(EnumerationAccounting)
	}
	s := &Service{
		enumeration: accounting,
		aliases:     make(map[string]int),
		scopes:      make([]Scope, len(scopes)),
		allScopes:   make([]int, len(scopes)),
	}
	primary := false
	for i, scope := range scopes {
		if scope.Primary && primary {
			return nil, failure(Ambiguous, errors.New("multiple primary query domains"))
		}
		primary = primary || scope.Primary
		scope.DNSName = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(scope.DNSName), "."))
		if scope.DNSName == "" || strings.ContainsAny(scope.DNSName, "\\/@") || hasControlRune(scope.DNSName) || scope.Open == nil {
			return nil, failure(InvalidRequest, errors.New("invalid query domain"))
		}
		scope.Aliases = slices.Clone(scope.Aliases)
		s.scopes[i] = scope
		s.allScopes[i] = i
		if err := s.registerAliases(i, scope); err != nil {
			return nil, err
		}
	}
	s.lifetime, s.retire = context.WithCancel(context.Background())
	return s, nil
}

// EnumerationUsage reports live leases for the service's accounting owner.
func (s *Service) EnumerationUsage() EnumerationStats {
	if s == nil {
		return EnumerationStats{}
	}
	return s.enumeration.Usage()
}

func (s *Service) registerAliases(index int, scope Scope) error {
	if err := s.registerAlias(index, scope.DNSName); err != nil {
		return err
	}
	for _, alias := range scope.Aliases {
		if err := s.registerAlias(index, alias); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) registerAlias(index int, alias string) error {
	key := strings.ToLower(strings.TrimSpace(alias))
	if key == "" || strings.ContainsAny(key, "\\/@") || hasControlRune(key) {
		return failure(InvalidRequest, errors.New("invalid query domain alias"))
	}
	if previous, ok := s.aliases[key]; ok && previous != index {
		return failure(Ambiguous, errors.New("query domain alias collision"))
	}
	s.aliases[key] = index
	return nil
}

// Retire releases enumeration leases without retaining a generation borrow.
func (s *Service) Retire() {
	if s != nil && s.retire != nil {
		s.retire()
	}
}

func (s *Service) parseName(name string) (string, []int, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, "/,") || hasControlRune(name) {
		return "", nil, failure(InvalidRequest, errors.New("invalid account name"))
	}
	qualifier, account := "", name
	if left, right, ok := strings.Cut(name, "\\"); ok {
		qualifier, account = left, right
	} else if left, right, ok := strings.Cut(name, "@"); ok {
		account, qualifier = left, right
	}
	if account == "" || strings.TrimSpace(account) != account || strings.ContainsAny(account, "\\@") || strings.ContainsAny(qualifier, "\\@") {
		return "", nil, failure(InvalidRequest, errors.New("invalid qualified account name"))
	}

	if qualifier != "" {
		index, ok := s.aliases[strings.ToLower(qualifier)]
		if !ok {
			return "", nil, failure(InvalidRequest, errors.New("unknown query domain qualifier"))
		}
		return account, s.allScopes[index : index+1], nil
	}
	if account != name {
		return "", nil, failure(InvalidRequest, errors.New("empty query domain qualifier"))
	}
	return account, s.allScopes, nil
}

// QualifiedName returns name in account@DNS-domain form without looking it up.
// An existing qualifier must select the same scope as selector.
func (s *Service) QualifiedName(selector, name string) (string, error) {
	if s == nil {
		return "", failure(Unavailable, errors.New("query service is nil"))
	}
	domain, err := s.selectDomain(selector)
	if err != nil {
		return "", err
	}
	account, indexes, err := s.parseName(name)
	if err != nil {
		return "", err
	}
	if strings.ContainsAny(name, "\\@") && (len(indexes) != 1 || indexes[0] != domain) {
		return "", failure(InvalidRequest, errors.New("conflicting account domain selectors"))
	}
	return account + "@" + s.scopes[domain].DNSName, nil
}

type session struct {
	backends []Backend
	fences   []func() error
}

type (
	atomicReadKey struct{}
	atomicRead    struct {
		owner *Service
		view  session
	}
)

// Atomic assembles a read-only projection under one freshness fence. The
// callback may be retried once and must not publish results or retain its
// context. Nested queries reuse the same backend views.
func (s *Service) Atomic(ctx context.Context, read func(context.Context) error) error {
	if read == nil {
		return failure(InvalidRequest, errors.New("atomic query callback is required"))
	}
	return execute(ctx, s, func(view session) error {
		request, cancel := context.WithCancel(context.WithValue(ctx, atomicReadKey{}, atomicRead{s, view}))
		defer cancel()
		return read(request)
	})
}

// queryResult holds the value accepted by the execution engine. It starts at
// the zero value and is private to one query invocation.
type queryResult[T any] struct {
	value T
}

func (dst *queryResult[T]) execute(ctx context.Context, s *Service, query func(session) (T, error)) error {
	var pending T
	err := execute(ctx, s, func(view session) error {
		var err error
		pending, err = query(view)
		return err
	})
	if err != nil {
		return err
	}
	dst.value = pending
	return nil
}

func execute(ctx context.Context, s *Service, query func(session) error) error {
	// Reject both nil and zero-value (&Service{}) receivers so callers cannot
	// run empty sessions without configured scopes or a lifecycle context.
	if s == nil || len(s.scopes) == 0 {
		return failure(Unavailable, errors.New("query service is nil"))
	}
	if ctx == nil {
		return failure(InvalidRequest, errors.New("query context is required"))
	}
	if err := ctx.Err(); err != nil {
		return classified(err)
	}
	if read, ok := ctx.Value(atomicReadKey{}).(atomicRead); ok && read.owner == s {
		err := query(read.view)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return classified(ctxErr)
		}
		return classified(err)
	}
	// A read-through may populate its own cache. Retry once under the new fence,
	// but never return a cross-domain result assembled across changing revisions.
	retry, err := executeFencedQuery(ctx, s, query, true)
	if !retry {
		return err
	}
	_, err = executeFencedQuery(ctx, s, query, false)
	return err
}

func executeFencedQuery(ctx context.Context, s *Service, query func(session) error, allowRetry bool) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, classified(err)
	}
	view, err := s.openSession(ctx)
	if err != nil {
		return false, err
	}
	err = query(view)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, classified(ctxErr)
	}
	if err != nil && CodeOf(err) != NotFound {
		if errors.Is(err, ldapattr.ErrIdentityChanged) && allowRetry {
			return true, nil
		}
		return false, classified(err)
	}
	fenceErr := view.checkFences()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return false, classified(ctxErr)
	}
	if fenceErr != nil {
		if errors.Is(fenceErr, ldapattr.ErrIdentityChanged) && allowRetry {
			return true, nil
		}
		return false, classified(fenceErr)
	}
	return false, classified(err)
}

func (s *Service) openSession(ctx context.Context) (session, error) {
	view := session{
		backends: make([]Backend, 0, len(s.scopes)),
		fences:   make([]func() error, 0, len(s.scopes)),
	}
	for _, scope := range s.scopes {
		backend, fence := scope.Open(ctx)
		if err := ctx.Err(); err != nil {
			return session{}, classified(err)
		}
		if backend == nil || fence == nil {
			return session{}, failure(Unavailable, errors.New("query owner is unavailable"))
		}
		view.backends = append(view.backends, backend)
		view.fences = append(view.fences, fence)
	}
	return view, nil
}

func (view session) checkFences() error {
	for _, fence := range view.fences {
		if err := fence(); err != nil {
			return err
		}
	}
	return nil
}

type scopeMatch[T any] struct {
	value T
	owner int
}

func one[T any](indexes []int, query func(int) (T, error)) (scopeMatch[T], error) {
	result := scopeMatch[T]{owner: -1}
	for _, i := range indexes {
		value, err := query(i)
		if CodeOf(err) == NotFound {
			continue
		}
		if err != nil {
			return scopeMatch[T]{owner: -1}, err
		}
		if result.owner != -1 {
			return scopeMatch[T]{owner: -1}, failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
		}
		result = scopeMatch[T]{value: value, owner: i}
	}
	if result.owner == -1 {
		return result, failure(NotFound, ldapattr.ErrIdentityNotFound)
	}
	return result, nil
}

func (s *Service) all() []int {
	return s.allScopes
}

func hasControlRune(value string) bool {
	return strings.IndexFunc(value, unicode.IsControl) >= 0
}

func validName(name string) bool {
	return name != "" && strings.TrimSpace(name) == name && !strings.ContainsAny(name, "\\/@,") && !hasControlRune(name)
}

func validUser(user *ldapattr.UserInfo) error {
	if user == nil || !validName(user.Username) ||
		strings.ContainsAny(user.Gecos+user.HomeDirectory+user.Shell, "\x00\r\n") {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	if strings.EqualFold(user.Username, "root") {
		return failure(NotFound, ldapattr.ErrIdentityNotFound)
	}
	if err := ldapattr.ValidatePOSIXID(user.UID, "uidNumber"); err != nil {
		return fmt.Errorf("validate user UID: %w", err)
	}
	if err := ldapattr.ValidatePOSIXID(user.GID, "gidNumber"); err != nil {
		return fmt.Errorf("validate user primary GID: %w", err)
	}
	return nil
}

func validGroup(group *ldapattr.GroupInfo) error {
	if group == nil || !validName(group.Name) {
		return failure(InvalidMapping, ldapattr.ErrInvalidMapping)
	}
	if strings.EqualFold(group.Name, "root") {
		return failure(NotFound, ldapattr.ErrIdentityNotFound)
	}
	if err := ldapattr.ValidatePOSIXID(group.GID, "gidNumber"); err != nil {
		return fmt.Errorf("validate group GID: %w", err)
	}
	return nil
}

func (s *Service) userID(view session, uid uint32) (*ldapattr.UserInfo, int, error) {
	match, err := one(s.all(), func(i int) (*ldapattr.UserInfo, error) {
		user, err := view.backends[i].GetUserByUID(uid)
		if err == nil {
			err = validUser(user)
			if err == nil && user.UID != uid {
				err = failure(InvalidMapping, ldapattr.ErrInvalidMapping)
			}
		}
		return user, err
	})
	return match.value, match.owner, err
}

func (s *Service) groupID(view session, gid uint32) (*ldapattr.GroupInfo, int, error) {
	match, err := one(s.all(), func(i int) (*ldapattr.GroupInfo, error) {
		group, err := view.backends[i].GetGroupByGID(gid)
		if err == nil {
			err = validGroup(group)
			if err == nil && group.GID != gid {
				err = failure(InvalidMapping, ldapattr.ErrInvalidMapping)
			}
		}
		return group, err
	})
	return match.value, match.owner, err
}

func sameUser(a, b *ldapattr.UserInfo, owner, reverse int) error {
	if a == nil || b == nil || owner != reverse || !strings.EqualFold(a.Username, b.Username) || a.UID != b.UID ||
		a.GID != b.GID || a.SID != b.SID || !strings.EqualFold(a.DN, b.DN) {
		return failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
	}
	return nil
}

func sameGroup(a, b *ldapattr.GroupInfo, owner, reverse int) error {
	if owner != reverse || !strings.EqualFold(a.Name, b.Name) || a.GID != b.GID || a.SID != b.SID ||
		!strings.EqualFold(a.DN, b.DN) {
		return failure(Ambiguous, ldapattr.ErrAmbiguousMapping)
	}
	return nil
}

func (s *Service) userName(view session, name string) (*ldapattr.UserInfo, int, error) {
	account, indexes, err := s.parseName(name)
	if err != nil {
		return nil, -1, err
	}
	if strings.EqualFold(account, "root") {
		return nil, -1, failure(NotFound, ldapattr.ErrIdentityNotFound)
	}
	match, err := one(indexes, func(i int) (*ldapattr.UserInfo, error) {
		user, lookupErr := view.backends[i].GetUserByName(account)
		if lookupErr == nil {
			lookupErr = validUser(user)
			if lookupErr == nil && !strings.EqualFold(user.Username, account) {
				lookupErr = failure(InvalidMapping, ldapattr.ErrInvalidMapping)
			}
		}
		return user, lookupErr
	})
	if err != nil {
		return nil, -1, err
	}
	user, owner := match.value, match.owner
	reverse, other, err := s.userID(view, user.UID)
	err = required(err)
	if err == nil {
		err = sameUser(user, reverse, owner, other)
	}
	if err == nil && len(s.scopes) > 1 {
		_, _, err = s.groupID(view, user.GID)
		err = required(err)
	}
	return user, owner, err
}

// UserByName returns a POSIX user with its owning DNS domain after verifying
// the UID mapping. Unqualified names must resolve uniquely across scopes.
func (s *Service) UserByName(ctx context.Context, name string) (*ldapattr.UserInfo, error) {
	var out queryResult[*ldapattr.UserInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.UserInfo, error) {
		user, owner, err := s.userName(view, name)
		if err != nil {
			return nil, err
		}
		userCopy := *user
		userCopy.Domain = s.scopes[owner].DNSName
		return &userCopy, nil
	})
	return out.value, err
}

// UserByUID resolves a valid POSIX UID across scopes and checks the reverse
// name mapping before returning the user with its owning DNS domain.
func (s *Service) UserByUID(ctx context.Context, uid uint32) (*ldapattr.UserInfo, error) {
	var out queryResult[*ldapattr.UserInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.UserInfo, error) {
		if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
			return nil, failure(InvalidRequest, err)
		}
		user, owner, err := s.userID(view, uid)
		if err != nil {
			return nil, err
		}
		reverse, err := view.backends[owner].GetUserByName(user.Username)
		if err != nil {
			return nil, required(err)
		}
		if err := validUser(reverse); err != nil {
			return nil, required(err)
		}
		if err := sameUser(user, reverse, owner, owner); err != nil {
			return nil, err
		}
		if len(s.scopes) > 1 {
			if _, _, err := s.groupID(view, user.GID); err != nil {
				return nil, required(err)
			}
		}
		userCopy := *user
		userCopy.Domain = s.scopes[owner].DNSName
		return &userCopy, nil
	})
	return out.value, err
}

func (s *Service) groupMembers(view session, group *ldapattr.GroupInfo, owner int) (*ldapattr.GroupInfo, error) {
	groupCopy := *group
	groupCopy.Domain = s.scopes[owner].DNSName
	groupCopy.Members = nil
	seen := make(map[string]bool)
	for _, rawMember := range group.Members {
		member, err := s.resolveMemberName(view, rawMember)
		if err != nil {
			return nil, err
		}
		user, owner, err := s.userName(view, member)
		if err != nil {
			return nil, required(fmt.Errorf("group member resolution: %w", err))
		}
		name := user.Username
		if len(s.scopes) > 1 {
			name += "@" + s.scopes[owner].DNSName
		}
		key := strings.ToLower(name)
		if !seen[key] {
			seen[key] = true
			groupCopy.Members = append(groupCopy.Members, name)
		}
	}
	return &groupCopy, nil
}

func (s *Service) resolveMemberName(view session, member string) (string, error) {
	if !strings.Contains(member, "=") {
		return member, nil
	}
	domain := ldapcache.DomainForDN(member)
	for i, scope := range s.scopes {
		if !strings.EqualFold(domain, scope.DNSName) {
			continue
		}
		// The owner validates DN syntax, ancestry and object class.
		name, err := view.backends[i].ResolveMemberName(member)
		if err != nil {
			return "", required(err)
		}
		return name + "@" + scope.DNSName, nil
	}
	return "", failure(InvalidMapping, errors.New("member belongs to an unselected domain"))
}

func (s *Service) groupName(view session, name string) (*ldapattr.GroupInfo, int, error) {
	account, indexes, err := s.parseName(name)
	if err != nil {
		return nil, -1, err
	}
	if strings.EqualFold(account, "root") {
		return nil, -1, failure(NotFound, ldapattr.ErrIdentityNotFound)
	}
	match, err := one(indexes, func(i int) (*ldapattr.GroupInfo, error) {
		group, lookupErr := view.backends[i].GetGroupByName(account)
		if lookupErr == nil {
			lookupErr = validGroup(group)
			if lookupErr == nil && !strings.EqualFold(group.Name, account) {
				lookupErr = failure(InvalidMapping, ldapattr.ErrInvalidMapping)
			}
		}
		return group, lookupErr
	})
	if err != nil {
		return nil, -1, err
	}
	group, owner := match.value, match.owner
	reverse, other, err := s.groupID(view, group.GID)
	if err != nil {
		return nil, -1, required(err)
	}
	if err := sameGroup(group, reverse, owner, other); err != nil {
		return nil, -1, err
	}
	return group, owner, nil
}

// GroupByName resolves a POSIX group by qualified or unqualified name, checks
// the GID mapping, and returns the group with its resolved member names.
func (s *Service) GroupByName(ctx context.Context, name string) (*ldapattr.GroupInfo, error) {
	var out queryResult[*ldapattr.GroupInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.GroupInfo, error) {
		group, owner, err := s.groupName(view, name)
		if err != nil {
			return nil, err
		}
		return s.groupMembers(view, group, owner)
	})
	return out.value, err
}

// GroupByGID resolves a POSIX GID across scopes, verifies the reverse name
// mapping, and returns the group with its resolved member names.
func (s *Service) GroupByGID(ctx context.Context, gid uint32) (*ldapattr.GroupInfo, error) {
	return s.groupByGID(ctx, gid, 0)
}

// GroupByGIDBounded is like GroupByGID but requires a positive maxMembers.
// It returns TooLarge if the raw membership exceeds that bound before resolution.
func (s *Service) GroupByGIDBounded(ctx context.Context, gid uint32, maxMembers int) (*ldapattr.GroupInfo, error) {
	if maxMembers <= 0 {
		return nil, failure(InvalidRequest, errors.New("positive member bound is required"))
	}
	return s.groupByGID(ctx, gid, maxMembers)
}

func (s *Service) groupByGID(ctx context.Context, gid uint32, maxMembers int) (*ldapattr.GroupInfo, error) {
	var out queryResult[*ldapattr.GroupInfo]
	err := out.execute(ctx, s, func(view session) (*ldapattr.GroupInfo, error) {
		if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
			return nil, failure(InvalidRequest, err)
		}
		group, owner, err := s.groupID(view, gid)
		if err != nil {
			return nil, err
		}
		reverse, err := view.backends[owner].GetGroupByName(group.Name)
		if err != nil {
			return nil, required(err)
		}
		if err := validGroup(reverse); err != nil {
			return nil, required(err)
		}
		if err := sameGroup(group, reverse, owner, owner); err != nil {
			return nil, err
		}
		if maxMembers > 0 && len(group.Members) > maxMembers {
			return nil, failure(TooLarge, errors.New("raw group membership exceeds query bound"))
		}
		return s.groupMembers(view, group, owner)
	})
	return out.value, err
}

// Membership holds a POSIX user, its primary GID, and distinct supplementary
// GIDs that exclude the primary GID.
type Membership struct {
	User          ldapattr.UserInfo
	Primary       uint32
	Supplementary []uint32
}

// Groups resolves the named user's primary and supplementary group IDs,
// verifying that each GID resolves before returning the membership.
func (s *Service) Groups(ctx context.Context, name string) (*Membership, error) {
	return s.groupMembership(ctx, name, 0)
}

// GroupsBounded is like Groups but requires a positive maxGroups. It returns
// TooLarge if either the raw backend list or the distinct GIDs including the
// primary GID exceed that bound.
func (s *Service) GroupsBounded(ctx context.Context, name string, maxGroups int) (*Membership, error) {
	if maxGroups <= 0 {
		return nil, failure(InvalidRequest, errors.New("positive group bound is required"))
	}
	return s.groupMembership(ctx, name, maxGroups)
}

func (s *Service) groupMembership(ctx context.Context, name string, maxGroups int) (*Membership, error) {
	var out queryResult[*Membership]
	err := out.execute(ctx, s, func(view session) (*Membership, error) {
		user, owner, err := s.userName(view, name)
		if err != nil {
			return nil, err
		}
		gids, err := view.backends[owner].GetUserGroups(user.Username)
		if err != nil {
			return nil, required(err)
		}
		if maxGroups > 0 && len(gids) > maxGroups {
			return nil, failure(TooLarge, errors.New("raw group list exceeds query bound"))
		}
		result := &Membership{User: *user, Primary: user.GID}
		result.User.Domain = s.scopes[owner].DNSName
		if err := s.fillSupplementaryGroups(view, result, gids, maxGroups); err != nil {
			return nil, err
		}
		return result, nil
	})
	return out.value, err
}

func (s *Service) fillSupplementaryGroups(view session, result *Membership, gids []uint32, maxGroups int) error {
	seen := make(map[uint32]bool)
	for _, gid := range append([]uint32{result.Primary}, gids...) {
		if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
			return fmt.Errorf("validate supplementary GID: %w", err)
		}
		if seen[gid] {
			continue
		}
		if maxGroups > 0 && len(seen) >= maxGroups {
			return failure(TooLarge, errors.New("distinct group list exceeds query bound"))
		}
		seen[gid] = true
		if _, _, err := s.groupID(view, gid); err != nil {
			return required(fmt.Errorf("membership GID resolution: %w", err))
		}
		if gid != result.Primary {
			result.Supplementary = append(result.Supplementary, gid)
		}
	}
	return nil
}

func required(err error) error {
	if CodeOf(err) == NotFound {
		return failure(InvalidMapping, err)
	}
	return err
}
