package ldapquery

import (
	"context"
	"fmt"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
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
	searcher  Searcher
	pageSize  int
	baseDN    string
	converter EntryConverter
	dcName    string
	ctx       context.Context
}

type dcNameProvider interface {
	DCName() string
}

// EntryConverter defines how LDAP entries are converted to application types.
type EntryConverter interface {
	UserFromEntry(entry *ldap.Entry) *ldapattr.UserInfo
	GroupFromEntry(entry *ldap.Entry) *ldapattr.GroupInfo
}

// DefaultEntryConverter uses ldapattr package for conversions.
type DefaultEntryConverter struct {
	homeDirBasePath string
}

func (d *DefaultEntryConverter) UserFromEntry(entry *ldap.Entry) *ldapattr.UserInfo {
	return ldapattr.EntryToUserInfoWithHomeDirBase(entry, d.homeDirBasePath)
}

func (d *DefaultEntryConverter) GroupFromEntry(entry *ldap.Entry) *ldapattr.GroupInfo {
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
func (qe *QueryExecutor) SearchWithPaging(searchRequest *ldap.SearchRequest) ([]*ldap.Entry, error) {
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
	if qe.pageSize <= 0 {
		sr, err := qe.searcher.Search(searchRequest)
		qe.observe(queryType, method, start, err)
		if err != nil {
			return nil, err
		}
		return sr.Entries, nil
	}

	entries := make([]*ldap.Entry, 0, qe.pageSize)
	pagingControl := ldap.NewControlPaging(uint32(qe.pageSize))

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		searchRequest.Controls = []ldap.Control{pagingControl}
		sr, err := qe.searcher.Search(searchRequest)
		if err != nil {
			qe.observe(queryType, method, start, err)
			return nil, err
		}
		entries = append(entries, sr.Entries...)

		control := ldap.FindControl(sr.Controls, ldap.ControlTypePaging)
		pagingResult, ok := control.(*ldap.ControlPaging)
		if !ok || pagingResult == nil || len(pagingResult.Cookie) == 0 {
			break
		}
		pagingControl.SetCookie(pagingResult.Cookie)
	}

	qe.observe(queryType, method, start, nil)
	return entries, nil
}

// GetUserByName retrieves a user by username.
// Returns the first matching user or error if not found.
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
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("user not found: %s", username)
	}

	return qe.converter.UserFromEntry(sr.Entries[0]), nil
}

// GetUserByUID retrieves a user by POSIX UID.
// Returns the first matching user or error if not found.
func (qe *QueryExecutor) GetUserByUID(uid uint32) (*ldapattr.UserInfo, error) {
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
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("user not found with uid: %d", uid)
	}

	return qe.converter.UserFromEntry(sr.Entries[0]), nil
}

// GetGroupByName retrieves a group by group name.
// Returns the first matching group or error if not found.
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
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("group not found: %s", groupname)
	}

	return qe.converter.GroupFromEntry(sr.Entries[0]), nil
}

// GetGroupByGID retrieves a group by POSIX GID.
// Returns the first matching group or error if not found.
func (qe *QueryExecutor) GetGroupByGID(gid uint32) (*ldapattr.GroupInfo, error) {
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
		return nil, fmt.Errorf("search failed: %v", err)
	}

	if len(sr.Entries) == 0 {
		return nil, fmt.Errorf("group not found with gid: %d", gid)
	}

	return qe.converter.GroupFromEntry(sr.Entries[0]), nil
}

// ListUsers returns all users from AD matching the user filter.
// Uses pagination if configured.
func (qe *QueryExecutor) ListUsers() ([]*ldapattr.UserInfo, error) {
	start := time.Now()
	searchRequest := ldap.NewSearchRequest(
		qe.baseDN,
		ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 0, false,
		"(&(objectClass=user)(objectCategory=person))",
		[]string{"sAMAccountName", "uidNumber", "gidNumber", "gecos", "homeDirectory", "unixHomeDirectory",
			"loginShell", "objectSid", "cn", "displayName", "distinguishedName"},
		nil,
	)

	entries, err := qe.SearchWithPaging(searchRequest)
	qe.observe("user.list_all", "QueryExecutor.ListUsers", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	users := make([]*ldapattr.UserInfo, 0, len(entries))
	for _, entry := range entries {
		users = append(users, qe.converter.UserFromEntry(entry))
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
		"(objectClass=group)",
		[]string{"sAMAccountName", "gidNumber", "objectSid", "member", "memberUid", "msSFU30MemberUid", "distinguishedName"},
		nil,
	)

	entries, err := qe.SearchWithPaging(searchRequest)
	qe.observe("group.list_all", "QueryExecutor.ListGroups", start, err)
	if err != nil {
		return nil, fmt.Errorf("search failed: %v", err)
	}

	groups := make([]*ldapattr.GroupInfo, 0, len(entries))
	for _, entry := range entries {
		groups = append(groups, qe.converter.GroupFromEntry(entry))
	}

	return groups, nil
}
