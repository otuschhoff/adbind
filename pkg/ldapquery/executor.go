package ldapquery

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/sidmapper"
	"github.com/otuschhoff/adbind/pkg/stats"
)

// Searcher defines the interface for LDAP search operations.
type Searcher interface {
	Search(searchRequest *ldap.SearchRequest) (*ldap.SearchResult, error)
}

type ContextSearcher interface {
	SearchContext(context.Context, *ldap.SearchRequest) (*ldap.SearchResult, error)
}

type scopedSearcher struct {
	ctx      context.Context
	searcher ContextSearcher
}

func (searcher scopedSearcher) Search(request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return searcher.searcher.SearchContext(searcher.ctx, request)
}

func (searcher scopedSearcher) SearchContext(ctx context.Context, request *ldap.SearchRequest) (*ldap.SearchResult, error) {
	return searcher.searcher.SearchContext(ctx, request)
}

func (qe *QueryExecutor) WithContext(ctx context.Context) *QueryExecutor {
	copy := *qe
	copy.ctx = ctx
	if searcher, ok := qe.searcher.(ContextSearcher); ok {
		copy.searcher = scopedSearcher{ctx, searcher}
	}
	return &copy
}

// QueryExecutor handles LDAP searches with pagination and result processing.
type QueryExecutor struct {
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
	copy := *qe
	copy.strictPaging = true
	return &copy
}

// WithInventoryBounds limits complete enumeration before accumulating pages.
func (qe *QueryExecutor) WithInventoryBounds(entries, bytes int) *QueryExecutor {
	copy := *qe
	copy.maxEntries, copy.maxBytes = entries, bytes
	if entries > 0 && copy.pageSize > entries {
		copy.pageSize = entries
	}
	return &copy
}

type dcNameProvider interface {
	DCName() string
}

func (qe *QueryExecutor) WithSearcher(searcher Searcher) *QueryExecutor {
	copy := *qe
	copy.searcher = searcher
	return &copy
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

func (d *DefaultEntryConverter) UserFromEntry(entry *ldap.Entry) (*ldapattr.UserInfo, error) {
	return ldapattr.EntryToUserInfoWithHomeDirBase(entry, d.homeDirBasePath)
}

func (d *DefaultEntryConverter) GroupFromEntry(entry *ldap.Entry) (*ldapattr.GroupInfo, error) {
	return ldapattr.EntryToGroupInfo(entry)
}

// NewQueryExecutor creates a QueryExecutor with default settings.
func NewQueryExecutor(searcher Searcher, baseDN string, pageSize int) *QueryExecutor {
	return NewQueryExecutorWithHomeDirBase(searcher, baseDN, pageSize, "")
}

// NewQueryExecutorWithHomeDirBase creates a QueryExecutor with a configurable fallback home-directory base path.
func NewQueryExecutorWithHomeDirBase(searcher Searcher, baseDN string, pageSize int, homeDirBasePath string) *QueryExecutor {
	dcName := ""
	if provider, ok := searcher.(dcNameProvider); ok {
		dcName = provider.DCName()
	}
	return &QueryExecutor{
		searcher:  searcher,
		baseDN:    baseDN,
		pageSize:  pageSize,
		converter: &DefaultEntryConverter{homeDirBasePath: homeDirBasePath},
		dcName:    dcName,
	}
}

func (qe *QueryExecutor) dc() string {
	return qe.dcName
}

func (qe *QueryExecutor) observe(queryType, method string, start time.Time, err error) {
	stats.ObserveDCLDAPQuery(qe.dc(), queryType, method, time.Since(start), err)
}

// SearchWithPaging executes an LDAP search with pagination support.
// If pageSize <= 0, returns all results without paging.
func (qe *QueryExecutor) SearchWithPaging(searchRequest *ldap.SearchRequest) (entries []*ldap.Entry, err error) {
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
	defer func() { qe.observe(queryType, method, start, err) }()
	if searchRequest == nil {
		return nil, &ldapattr.MappingError{Attribute: "search", Kind: ldapattr.ErrInvalidMapping}
	}
	if qe.strictPaging && (qe.pageSize <= 0 || qe.maxEntries <= 0 || qe.maxBytes <= 0) {
		return nil, fmt.Errorf("strict complete paging requires positive page, record and byte bounds")
	}
	request := *searchRequest
	totalBytes := 0
	cookies := make(map[[32]byte]bool)
	var pagingControl *ldap.ControlPaging
	if qe.pageSize > 0 {
		entries = make([]*ldap.Entry, 0, qe.pageSize)
		pagingControl = ldap.NewControlPaging(uint32(qe.pageSize))
		request.Controls = make([]ldap.Control, 0, len(searchRequest.Controls)+1)
		for _, control := range searchRequest.Controls {
			if control == nil {
				return nil, &ldapattr.MappingError{Attribute: "search", Kind: ldapattr.ErrInvalidMapping}
			}
			if control.GetControlType() != ldap.ControlTypePaging {
				request.Controls = append(request.Controls, control)
			}
		}
		request.Controls = append(request.Controls, pagingControl)
	}
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		sr, err := qe.searcher.Search(&request)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err != nil {
			return nil, err
		}
		if sr == nil {
			return nil, &ldapattr.MappingError{Attribute: "search", Kind: ldapattr.ErrInvalidMapping}
		}
		if len(sr.Referrals) != 0 {
			return nil, fmt.Errorf("complete LDAP search returned unresolved referrals")
		}
		for _, entry := range sr.Entries {
			if entry == nil {
				return nil, &ldapattr.MappingError{Attribute: "search", Kind: ldapattr.ErrInvalidMapping}
			}
			if qe.maxEntries > 0 {
				size := len(entry.DN) + 128
				for _, attr := range entry.Attributes {
					if attr == nil {
						return nil, fmt.Errorf("complete LDAP search returned nil attribute")
					}
					size += len(attr.Name) + 96
					for _, value := range attr.Values {
						size += len(value) + 32
					}
					for _, value := range attr.ByteValues {
						size += len(value) + 32
					}
				}
				if size > qe.maxBytes-totalBytes {
					return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("complete inventory exceeds byte budget"))
				}
				totalBytes += size
			}
		}
		if qe.maxEntries > 0 && len(sr.Entries) > qe.maxEntries-len(entries) {
			return nil, ldap.NewError(ldap.LDAPResultAdminLimitExceeded, errors.New("complete inventory exceeds record budget"))
		}
		if pagingControl == nil {
			return sr.Entries, nil
		}
		entries = append(entries, sr.Entries...)

		if qe.strictPaging && (len(sr.Controls) != 1 || sr.Controls[0] == nil ||
			sr.Controls[0].GetControlType() != ldap.ControlTypePaging || len(sr.Entries) > qe.pageSize) {
			return nil, fmt.Errorf("complete LDAP search has invalid paging receipt or page size")
		}
		control := ldap.FindControl(sr.Controls, ldap.ControlTypePaging)
		if control == nil {
			if qe.strictPaging {
				return nil, fmt.Errorf("complete LDAP search omitted paging receipt")
			}
			return entries, nil
		}
		pagingResult, ok := control.(*ldap.ControlPaging)
		if !ok || pagingResult == nil {
			return nil, &ldapattr.MappingError{Attribute: "search", Kind: ldapattr.ErrInvalidMapping}
		}
		if qe.strictPaging && len(pagingResult.Cookie) > 4096 {
			return nil, fmt.Errorf("complete LDAP search has an oversized paging cookie")
		}
		if len(pagingResult.Cookie) == 0 {
			return entries, nil
		}
		if qe.strictPaging {
			hash := sha256.Sum256(pagingResult.Cookie)
			if len(sr.Entries) == 0 || cookies[hash] {
				return nil, fmt.Errorf("complete LDAP search returned invalid or repeated paging progress")
			}
			cookies[hash] = true
		}
		pagingControl.SetCookie(append([]byte(nil), pagingResult.Cookie...))
	}
}

// GetUserByName retrieves a user by username.
// Requires a unique identity and a unique explicit POSIX UID.
func (qe *QueryExecutor) GetUserByName(username string) (*ldapattr.UserInfo, error) {
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username)),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	sr, err := qe.searcher.Search(searchRequest)
	qe.observe("user.by_samaccountname", "QueryExecutor.GetUserByName", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(sr, "sAMAccountName")
	if err != nil {
		return nil, err
	}
	user, err := qe.converter.UserFromEntry(entry)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(user.Username), strings.TrimSpace(username)) {
		return nil, &ldapattr.MappingError{Attribute: "sAMAccountName", Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(qe.searcher, qe.baseDN).ValidateID(entry, "user", "uidNumber"); err != nil {
		return nil, err
	}
	return user, nil
}

// GetUserByUID retrieves a user by POSIX UID.
// Rejects duplicate UID mappings instead of choosing the first match.
func (qe *QueryExecutor) GetUserByUID(uid uint32) (*ldapattr.UserInfo, error) {
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return nil, err
	}
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(uidNumber=%d))", uid),
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	sr, err := qe.searcher.Search(searchRequest)
	qe.observe("user.by_uid", "QueryExecutor.GetUserByUID", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(sr, "uidNumber")
	if err != nil {
		return nil, err
	}
	user, err := qe.converter.UserFromEntry(entry)
	if err != nil {
		return nil, err
	}
	if user.UID != uid {
		return nil, &ldapattr.MappingError{Attribute: "uidNumber", Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(qe.searcher, qe.baseDN).ValidateSID(entry, "user", "uidNumber"); err != nil {
		return nil, err
	}
	return user, nil
}

// GetGroupByName retrieves a group by group name.
// Requires a unique identity and a unique explicit POSIX GID.
func (qe *QueryExecutor) GetGroupByName(groupname string) (*ldapattr.GroupInfo, error) {
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(sAMAccountName=%s))", ldap.EscapeFilter(groupname)),
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "memberUid", "msSFU30MemberUid", "distinguishedName"},
		nil,
	)

	sr, err := qe.searcher.Search(searchRequest)
	qe.observe("group.by_samaccountname", "QueryExecutor.GetGroupByName", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(sr, "sAMAccountName")
	if err != nil {
		return nil, err
	}
	group, err := qe.converter.GroupFromEntry(entry)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(group.Name), strings.TrimSpace(groupname)) {
		return nil, &ldapattr.MappingError{Attribute: "sAMAccountName", Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(qe.searcher, qe.baseDN).ValidateID(entry, "group", "gidNumber"); err != nil {
		return nil, err
	}
	return group, nil
}

// GetGroupByGID retrieves a group by POSIX GID.
// Rejects duplicate GID mappings instead of choosing the first match.
func (qe *QueryExecutor) GetGroupByGID(gid uint32) (*ldapattr.GroupInfo, error) {
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return nil, err
	}
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=group)(gidNumber=%d))", gid),
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "memberUid", "msSFU30MemberUid", "distinguishedName"},
		nil,
	)

	sr, err := qe.searcher.Search(searchRequest)
	qe.observe("group.by_gid", "QueryExecutor.GetGroupByGID", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	entry, err := ldapattr.EntryFromResult(sr, "gidNumber")
	if err != nil {
		return nil, err
	}
	group, err := qe.converter.GroupFromEntry(entry)
	if err != nil {
		return nil, err
	}
	if group.GID != gid {
		return nil, &ldapattr.MappingError{Attribute: "gidNumber", Kind: ldapattr.ErrInvalidMapping}
	}
	if err := sidmapper.NewMapper(qe.searcher, qe.baseDN).ValidateSID(entry, "group", "gidNumber"); err != nil {
		return nil, err
	}
	return group, nil
}

// ListUsers returns all users from AD matching the user filter.
// Uses pagination if configured.
func (qe *QueryExecutor) ListUsers() ([]*ldapattr.UserInfo, error) {
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=user)(uidNumber=*))",
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName", "objectClass", "objectCategory"},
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
		id, err := ldapattr.POSIXID(entry, "uidNumber")
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, &ldapattr.MappingError{Attribute: "uidNumber", Kind: ldapattr.ErrAmbiguousMapping}
		}
		seen[id] = struct{}{}
		if err := checkEnumerationSID(entry, seenSIDs); err != nil {
			return nil, err
		}
		if isNonPersonEntry(entry) {
			continue
		}
		if _, err := ldapattr.POSIXID(entry, "gidNumber"); err != nil {
			if errors.Is(err, ldapattr.ErrMissingMapping) {
				logging.Debugf("[LDAP] Excluding non-POSIX enumeration entry: %v", err)
				continue
			}
			return nil, err
		}
		user, err := qe.converter.UserFromEntry(entry)
		if err != nil {
			return nil, err
		}
		users = append(users, user)
	}

	return users, nil
}

// ListGroups returns all groups from AD.
// Uses pagination if configured.
func (qe *QueryExecutor) ListGroups() ([]*ldapattr.GroupInfo, error) {
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=group)(gidNumber=*))",
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "memberUid", "msSFU30MemberUid", "distinguishedName"},
		nil,
	)

	entries, err := qe.SearchWithPaging(searchRequest)
	qe.observe("group.list_all", "QueryExecutor.ListGroups", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}

	groups := make([]*ldapattr.GroupInfo, 0, len(entries))
	seen := make(map[uint32]struct{}, len(entries))
	seenSIDs := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		group, err := qe.converter.GroupFromEntry(entry)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[group.GID]; duplicate {
			return nil, &ldapattr.MappingError{Attribute: "gidNumber", Kind: ldapattr.ErrAmbiguousMapping}
		}
		seen[group.GID] = struct{}{}
		if err := checkEnumerationSID(entry, seenSIDs); err != nil {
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
		return err
	}
	if _, duplicate := seen[sid]; duplicate {
		return &ldapattr.MappingError{Attribute: "objectSid", Kind: ldapattr.ErrAmbiguousMapping}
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
	start := time.Now()
	request := ldap.NewSearchRequest(
		qe.baseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		fmt.Sprintf("(&(objectClass=user)(sAMAccountName=%s))", ldap.EscapeFilter(username)),
		[]string{"distinguishedName"}, nil,
	)
	result, err := qe.searcher.Search(request)
	qe.observe("user.bind_dn", "QueryExecutor.UserDNByName", start, err)
	if err != nil {
		return "", fmt.Errorf("bind target search: %w", err)
	}
	entry, err := ldapattr.EntryFromResult(result, "sAMAccountName")
	if err != nil {
		return "", err
	}
	dn, err := ldap.ParseDN(entry.DN)
	if err != nil || len(dn.RDNs) == 0 {
		return "", &ldapattr.MappingError{Attribute: "distinguishedName", Kind: ldapattr.ErrInvalidMapping}
	}
	return entry.DN, nil
}
