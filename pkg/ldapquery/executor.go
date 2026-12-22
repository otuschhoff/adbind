// Package ldapquery executes LDAP searches and converts the results into
// application identity records.
package ldapquery

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	sdkldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
	"github.com/otuschhoff/adbind/pkg/stats"
	"github.com/otuschhoff/ldap/v3"
)

// Searcher defines the interface for LDAP search operations.
type Searcher interface {
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

// ContextSearcher is the optional search capability used to propagate request contexts.
type ContextSearcher interface {
	SearchContext(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error)
}

type scopedSearcher struct {
	ctx context.Context
	ContextSearcher
}

func (searcher scopedSearcher) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return searcher.SearchContext(searcher.ctx, request)
}

// WithContext returns a copy scoped to ctx without replacing the underlying
// searcher or nesting scopedSearcher wrappers. Only a ContextSearcher receives
// ctx in its search call.
func (qe *QueryExecutor) WithContext(ctx context.Context) *QueryExecutor {
	if qe == nil {
		return &QueryExecutor{ctx: ctx}
	}
	scoped := *qe
	scoped.ctx = ctx
	if existing, ok := qe.searcher.(scopedSearcher); ok {
		scoped.searcher = scopedSearcher{ctx, existing.ContextSearcher}
	} else if searcher, ok := qe.searcher.(ContextSearcher); ok {
		scoped.searcher = scopedSearcher{ctx, searcher}
	}
	return &scoped
}

// QueryExecutor handles LDAP searches with pagination and result processing.
type QueryExecutor struct {
	logger *logging.Logger

	metrics              *stats.Collector
	searcher             Searcher
	pageSize             int
	baseDN               string
	converter            EntryConverter
	dcName               string
	ctx                  context.Context
	maxEntries, maxBytes int
	strictPaging         bool
}

// WithStrictPaging requires a terminal server paging receipt and rejects
// stalled/repeated cookies. It is opt-in for schema-specific complete reads.
func (qe *QueryExecutor) WithStrictPaging() *QueryExecutor {
	if qe == nil {
		return &QueryExecutor{strictPaging: true}
	}
	strict := *qe
	strict.strictPaging = true
	return &strict
}

// WithInventoryBounds limits complete enumeration before accumulating pages.
func (qe *QueryExecutor) WithInventoryBounds(entries, bytes int) *QueryExecutor {
	if qe == nil {
		return &QueryExecutor{maxEntries: entries, maxBytes: bytes}
	}
	bounded := *qe
	bounded.maxEntries, bounded.maxBytes = entries, bytes
	if entries > 0 && bounded.pageSize > entries {
		bounded.pageSize = entries
	}
	return &bounded
}

type dcNameProvider interface {
	DCName() string
}

// WithSearcher returns a copy with the supplied searcher and unchanged query
// settings, including the controller name used for metrics.
func (qe *QueryExecutor) WithSearcher(searcher Searcher) *QueryExecutor {
	if qe == nil {
		return &QueryExecutor{searcher: searcher}
	}
	updated := *qe
	updated.searcher = searcher
	return &updated
}

// EntryConverter defines how LDAP entries are converted to application types.
type EntryConverter interface {
	UserFromEntry(entry *ldap.Entry) (*ldapattr.UserInfo, error)
	GroupFromEntry(entry *ldap.Entry) (*ldapattr.GroupInfo, error)
}

// DefaultEntryConverter uses ldapattr package for conversions.
type DefaultEntryConverter struct {
	homeDirBasePath string
}

// UserFromEntry applies the configured fallback home-directory base when converting a user.
func (d *DefaultEntryConverter) UserFromEntry(entry *ldap.Entry) (*ldapattr.UserInfo, error) {
	homeDirBasePath := ""
	if d != nil {
		homeDirBasePath = d.homeDirBasePath
	}
	user, err := ldapattr.EntryToUserInfoWithHomeDirBase(entry, homeDirBasePath)
	if err != nil {
		return user, fmt.Errorf("map LDAP user attributes: %w", err)
	}
	return user, nil
}

// GroupFromEntry applies the standard LDAP group mapping without user-specific defaults.
func (d *DefaultEntryConverter) GroupFromEntry(entry *ldap.Entry) (*ldapattr.GroupInfo, error) {
	group, err := ldapattr.EntryToGroupInfo(entry)
	if err != nil {
		return group, fmt.Errorf("map LDAP group attributes: %w", err)
	}
	return group, nil
}

// NewQueryExecutor creates a QueryExecutor with default settings.
func NewQueryExecutor(appLogger *logging.Logger, searcher Searcher, baseDN string, pageSize int) *QueryExecutor {
	return NewQueryExecutorWithHomeDirBase(appLogger, searcher, baseDN, pageSize, "")
}

// NewQueryExecutorWithHomeDirBase creates a QueryExecutor with a configurable fallback home-directory base path.
func NewQueryExecutorWithHomeDirBase(appLogger *logging.Logger, searcher Searcher, baseDN string, pageSize int, homeDirBasePath string) *QueryExecutor {
	dcName := ""
	if provider, ok := searcher.(dcNameProvider); ok {
		dcName = provider.DCName()
	}
	var metrics *stats.Collector
	if provider, ok := searcher.(interface{ Metrics() *stats.Collector }); ok {
		metrics = provider.Metrics()
	}
	return &QueryExecutor{
		logger:    appLogger,
		metrics:   metrics,
		searcher:  searcher,
		baseDN:    baseDN,
		pageSize:  pageSize,
		converter: &DefaultEntryConverter{homeDirBasePath: homeDirBasePath},
		dcName:    dcName,
	}
}

func (qe *QueryExecutor) observe(queryType, method string, start time.Time, err error) {
	qe.metrics.ObserveDCLDAPQuery(qe.dcName, queryType, method, time.Since(start), err)
}

func (qe *QueryExecutor) requireSearcher() error {
	if qe == nil || qe.searcher == nil {
		return errors.New("LDAP query executor searcher is not configured")
	}
	return nil
}

func (qe *QueryExecutor) requireConverter() error {
	if qe == nil || qe.searcher == nil || qe.converter == nil {
		return errors.New("LDAP query executor is not configured")
	}
	return nil
}

const (
	attrGecos             = "gecos"
	attrHomeDirectory     = "homeDirectory"
	attrUnixHomeDirectory = "unixHomeDirectory"
	attrLoginShell        = "loginShell"
	attrDisplayName       = "displayName"
	attrDistinguishedName = "distinguishedName"
	attrMemberUID         = "memberUid"
	attrMSSFU30MemberUID  = "msSFU30MemberUid"
)

// SearchWithPaging executes an LDAP search with pagination support.
// If pageSize <= 0, returns all results without paging.
func (qe *QueryExecutor) SearchWithPaging(searchRequest *ldap.SearchRequest) ([]*ldap.Entry, error) {
	if err := qe.requireSearcher(); err != nil {
		return nil, err
	}
	ctx := qe.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	qe = qe.WithContext(ctx)
	start := time.Now()
	method := "QueryExecutor.SearchWithPaging"
	queryType := "search.paged"
	var err error
	defer func() { qe.observe(queryType, method, start, err) }()
	entries, err := qe.collectPages(ctx, searchRequest)
	if errors.Is(err, sdkldap.ErrMalformed) {
		err = &ldapattr.MappingError{Attribute: "search", Kind: ldapattr.ErrInvalidMapping}
		return nil, err
	}
	return entries, err
}

// GetUserByName retrieves a user by username.
// Requires a unique identity and a unique explicit POSIX UID.
func (qe *QueryExecutor) GetUserByName(username string) (*ldapattr.UserInfo, error) {
	if err := qe.requireConverter(); err != nil {
		return nil, err
	}
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(%s=user)(%s=%s))", schema.AttrObjectClass, schema.AttrSAMAccountName, sdkldap.EscapeFilter(username)),
		[]string{
			schema.AttrSAMAccountName, schema.AttrUIDNumber, schema.AttrGIDNumber, attrGecos, attrHomeDirectory, attrUnixHomeDirectory,
			attrLoginShell, schema.AttrObjectSID, "cn", attrDisplayName, attrDistinguishedName,
		},
		nil,
	)

	sr, err := qe.searcher.Search(searchRequest)
	qe.observe("user.by_samaccountname", "QueryExecutor.GetUserByName", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(sr, schema.AttrSAMAccountName)
	if err != nil {
		return nil, fmt.Errorf("select user by account name: %w", err)
	}
	user, err := qe.converter.UserFromEntry(entry)
	if err != nil {
		return nil, fmt.Errorf("map user by account name: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(user.Username), strings.TrimSpace(username)) {
		return nil, &ldapattr.MappingError{Attribute: schema.AttrSAMAccountName, Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(qe.searcher, qe.baseDN).ValidateID(entry, "user", schema.AttrUIDNumber); err != nil {
		return nil, fmt.Errorf("verify account UID: %w", err)
	}
	return user, nil
}

// GetUserByUID retrieves a user by POSIX UID.
// Rejects duplicate UID mappings instead of choosing the first match.
func (qe *QueryExecutor) GetUserByUID(uid uint32) (*ldapattr.UserInfo, error) {
	if err := qe.requireConverter(); err != nil {
		return nil, err
	}
	if err := ldapattr.ValidatePOSIXID(uid, schema.AttrUIDNumber); err != nil {
		return nil, fmt.Errorf("validate lookup UID: %w", err)
	}
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(uidNumber=%d))", uid),
		[]string{
			schema.AttrSAMAccountName, schema.AttrUIDNumber, schema.AttrGIDNumber, attrGecos, attrHomeDirectory, attrUnixHomeDirectory,
			attrLoginShell, schema.AttrObjectSID, "cn", attrDisplayName, attrDistinguishedName,
		},
		nil,
	)

	sr, err := qe.searcher.Search(searchRequest)
	qe.observe("user.by_uid", "QueryExecutor.GetUserByUID", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(sr, schema.AttrUIDNumber)
	if err != nil {
		return nil, fmt.Errorf("select user by UID: %w", err)
	}
	user, err := qe.converter.UserFromEntry(entry)
	if err != nil {
		return nil, fmt.Errorf("map user by UID: %w", err)
	}
	if user.UID != uid {
		return nil, &ldapattr.MappingError{Attribute: schema.AttrUIDNumber, Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(qe.searcher, qe.baseDN).ValidateSID(entry, "user", schema.AttrUIDNumber); err != nil {
		return nil, fmt.Errorf("verify user SID for UID: %w", err)
	}
	return user, nil
}

// GetGroupByName retrieves a group by group name.
// Requires a unique identity and a unique explicit POSIX GID.
func (qe *QueryExecutor) GetGroupByName(groupname string) (*ldapattr.GroupInfo, error) {
	if err := qe.requireConverter(); err != nil {
		return nil, err
	}
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(%s=group)(%s=%s))", schema.AttrObjectClass, schema.AttrSAMAccountName, sdkldap.EscapeFilter(groupname)),
		[]string{schema.AttrSAMAccountName, schema.AttrGIDNumber, schema.AttrObjectSID, schema.AttrMember, attrMemberUID, attrMSSFU30MemberUID, attrDistinguishedName},
		nil,
	)

	sr, err := qe.searcher.Search(searchRequest)
	qe.observe("group.by_samaccountname", "QueryExecutor.GetGroupByName", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(sr, schema.AttrSAMAccountName)
	if err != nil {
		return nil, fmt.Errorf("select group by account name: %w", err)
	}
	group, err := qe.converter.GroupFromEntry(entry)
	if err != nil {
		return nil, fmt.Errorf("map group by account name: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(group.Name), strings.TrimSpace(groupname)) {
		return nil, &ldapattr.MappingError{Attribute: schema.AttrSAMAccountName, Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(qe.searcher, qe.baseDN).ValidateID(entry, "group", schema.AttrGIDNumber); err != nil {
		return nil, fmt.Errorf("verify account GID: %w", err)
	}
	return group, nil
}

// GetGroupByGID retrieves a group by POSIX GID.
// Rejects duplicate GID mappings instead of choosing the first match.
func (qe *QueryExecutor) GetGroupByGID(gid uint32) (*ldapattr.GroupInfo, error) {
	if err := qe.requireConverter(); err != nil {
		return nil, err
	}
	if err := ldapattr.ValidatePOSIXID(gid, schema.AttrGIDNumber); err != nil {
		return nil, fmt.Errorf("validate lookup GID: %w", err)
	}
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(gidNumber=%d))", gid),
		[]string{schema.AttrSAMAccountName, schema.AttrGIDNumber, schema.AttrObjectSID, schema.AttrMember, attrMemberUID, attrMSSFU30MemberUID, attrDistinguishedName},
		nil,
	)

	sr, err := qe.searcher.Search(searchRequest)
	qe.observe("group.by_gid", "QueryExecutor.GetGroupByGID", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(sr, schema.AttrGIDNumber)
	if err != nil {
		return nil, fmt.Errorf("select group by GID: %w", err)
	}
	group, err := qe.converter.GroupFromEntry(entry)
	if err != nil {
		return nil, fmt.Errorf("map group by GID: %w", err)
	}
	if group.GID != gid {
		return nil, &ldapattr.MappingError{Attribute: schema.AttrGIDNumber, Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(qe.searcher, qe.baseDN).ValidateSID(entry, "group", schema.AttrGIDNumber); err != nil {
		return nil, fmt.Errorf("verify group SID for GID: %w", err)
	}
	return group, nil
}

// ListUsers returns all users from AD matching the user filter.
// Uses pagination if configured.
func (qe *QueryExecutor) ListUsers() ([]*ldapattr.UserInfo, error) {
	if err := qe.requireConverter(); err != nil {
		return nil, err
	}
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=user)(uidNumber=*))",
		[]string{
			schema.AttrSAMAccountName, schema.AttrUIDNumber, schema.AttrGIDNumber, attrGecos, attrHomeDirectory, attrUnixHomeDirectory,
			attrLoginShell, schema.AttrObjectSID, "cn", attrDisplayName, attrDistinguishedName, schema.AttrObjectClass, "objectCategory",
		},
		nil,
	)

	entries, err := qe.SearchWithPaging(searchRequest)
	qe.observe("user.list_all", "QueryExecutor.ListUsers", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	users := make([]*ldapattr.UserInfo, 0, len(entries))
	seen := make(map[uint32]struct{}, len(entries))
	seenSIDs := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		id, err := ldapattr.POSIXID(entry, schema.AttrUIDNumber)
		if err != nil {
			return nil, fmt.Errorf("read enumerated user UID: %w", err)
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, &ldapattr.MappingError{Attribute: schema.AttrUIDNumber, Kind: ldapattr.ErrAmbiguousMapping}
		}
		seen[id] = struct{}{}
		if sidErr := checkEnumerationSID(entry, seenSIDs); sidErr != nil {
			return nil, sidErr
		}
		if isNonPersonEntry(entry) {
			continue
		}
		_, gidErr := ldapattr.POSIXID(entry, schema.AttrGIDNumber)
		switch {
		case errors.Is(gidErr, ldapattr.ErrMissingMapping):
			qe.logger.Debugf("[LDAP] Excluding non-POSIX enumeration entry: %v", gidErr)
			continue
		case gidErr != nil:
			return nil, fmt.Errorf("read enumerated user GID: %w", gidErr)
		}
		user, err := qe.converter.UserFromEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("map enumerated user: %w", err)
		}
		users = append(users, user)
	}

	return users, nil
}

// ListGroups returns all groups from AD.
// Uses pagination if configured.
func (qe *QueryExecutor) ListGroups() ([]*ldapattr.GroupInfo, error) {
	if err := qe.requireConverter(); err != nil {
		return nil, err
	}
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=group)(gidNumber=*))",
		[]string{schema.AttrSAMAccountName, schema.AttrGIDNumber, schema.AttrObjectSID, schema.AttrMember, attrMemberUID, attrMSSFU30MemberUID, attrDistinguishedName},
		nil,
	)

	entries, err := qe.SearchWithPaging(searchRequest)
	qe.observe("group.list_all", "QueryExecutor.ListGroups", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	if len(entries) == 0 {
		return []*ldapattr.GroupInfo{}, nil
	}
	// Don't size the result and duplicate maps until the first row is valid.
	first, err := qe.converter.GroupFromEntry(entries[0])
	if err != nil {
		return nil, fmt.Errorf("map enumerated group: %w", err)
	}
	if len(entries) == 1 {
		return []*ldapattr.GroupInfo{first}, nil
	}

	groups := make([]*ldapattr.GroupInfo, 1, len(entries))
	groups[0] = first
	seen := make(map[uint32]struct{}, len(entries))
	seen[first.GID] = struct{}{}
	seenSIDs := make(map[string]struct{}, len(entries))
	if first.SID != "" {
		seenSIDs[first.SID] = struct{}{}
	}
	for _, entry := range entries[1:] {
		group, err := qe.converter.GroupFromEntry(entry)
		if err != nil {
			return nil, fmt.Errorf("map enumerated group: %w", err)
		}
		if _, duplicate := seen[group.GID]; duplicate {
			return nil, &ldapattr.MappingError{Attribute: schema.AttrGIDNumber, Kind: ldapattr.ErrAmbiguousMapping}
		}
		seen[group.GID] = struct{}{}
		// The group converter already validated and canonicalized this SID.
		if err := recordEnumerationSID(group.SID, seenSIDs); err != nil {
			return nil, err
		}
		groups = append(groups, group)
	}

	return groups, nil
}

func checkEnumerationSID(entry *ldap.Entry, seen map[string]struct{}) error {
	sid, err := ldapattr.EntrySID(entry)
	if errors.Is(err, ldapattr.ErrMissingMapping) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read enumerated object SID: %w", err)
	}
	return recordEnumerationSID(sid, seen)
}

func recordEnumerationSID(sid string, seen map[string]struct{}) error {
	if sid == "" {
		return nil
	}
	if _, duplicate := seen[sid]; duplicate {
		return &ldapattr.MappingError{Attribute: schema.AttrObjectSID, Kind: ldapattr.ErrAmbiguousMapping}
	}
	seen[sid] = struct{}{}
	return nil
}

func isNonPersonEntry(entry *ldap.Entry) bool {
	for _, class := range entry.GetEqualFoldAttributeValues("objectClass") {
		if strings.EqualFold(class, "computer") {
			return true
		}
	}
	categories := entry.GetEqualFoldAttributeValues("objectCategory")
	for _, category := range categories {
		if strings.Contains(strings.ToLower(category), "person") {
			return false
		}
	}
	return len(categories) > 0
}

// UserDNByName resolves a bind target without requiring a Unix identity.
func (qe *QueryExecutor) UserDNByName(username string) (string, error) {
	if err := qe.requireSearcher(); err != nil {
		return "", err
	}
	start := time.Now()
	request := ldap.NewSearchRequest(
		qe.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(%s=user)(%s=%s))", schema.AttrObjectClass, schema.AttrSAMAccountName, sdkldap.EscapeFilter(username)),
		[]string{"distinguishedName"}, nil,
	)
	result, err := qe.searcher.Search(request)
	qe.observe("user.bind_dn", "QueryExecutor.UserDNByName", start, err)
	if err != nil {
		return "", fmt.Errorf("bind target search: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, schema.AttrSAMAccountName)
	if err != nil {
		return "", fmt.Errorf("select bind target: %w", err)
	}
	dn, err := sdkldap.ParseDN(entry.DN)
	if err != nil || len(dn.RDNs()) == 0 {
		return "", &ldapattr.MappingError{Attribute: "distinguishedName", Kind: ldapattr.ErrInvalidMapping}
	}
	return entry.DN, nil
}
