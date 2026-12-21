// Package handlers implements request handling for winbindd protocol commands.
// It translates winbindd requests into LDAP queries and formats responses.
package handlers

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	adldap "github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/adbind/pkg/protocol"
	gldap "github.com/otuschhoff/ldap/v3"
)

// Handler implements the RequestHandler interface and processes winbindd commands.
// It connects to Active Directory via LDAP to fulfill requests.
type Handler struct {
	logger *logging.Logger

	*handlerState
	adClient    *ldapclient.ADClient
	domainObj   *domain.Domain
	authBackend AuthBackend
	queries     *identityquery.Service
	queryErr    error
	requestCtx  context.Context
	semantic    bool
}

// AuthBackend authenticates credentials against the handler's read-owned domain.
type AuthBackend interface {
	AuthenticateUser(username, password string) error
}

type handlerState struct {
	ldapClient      adldap.Client // Injected LDAP client (can be nil for backward compatibility)
	domain          string
	dnsDomain       string
	protocolVersion int
	config          *config.Config
	logCallDuration atomic.Bool
	logCallStats    bool

	callStatsInterval  time.Duration
	callStatsMu        sync.Mutex
	callStats          map[uint32]*callAggregate
	callInFlight       map[*protocol.WinbinddRequest]callDurBreakdown
	callStatsStop      chan struct{}
	callStatsStartedAt time.Time
	callStatsLastAt    time.Time

	userListCache  listReplyCache
	groupListCache listReplyCache
}

const samLookupTimeLimitSec = 5

var (
	errExcludedUserNotFound  = errors.New("user not found: excluded root or invalid POSIX identity")
	errExcludedGroupNotFound = errors.New("group not found: excluded root or invalid POSIX identity")
)

// SetDomainObject updates the production handler's domain owner and query boundary.
func (h *Handler) SetDomainObject(d *domain.Domain) {
	if h == nil {
		return
	}
	h.domainObj = d
	if h.semantic {
		h.queryErr = h.initializeQueryBoundary()
	}
}

// SetLogCallDuration controls per-call duration suffixes in diagnostic replies.
func (h *Handler) SetLogCallDuration(enabled bool) {
	if h == nil || h.handlerState == nil {
		return
	}
	h.logCallDuration.Store(enabled)
}

// EffectiveProtocolVersion returns the configured version or the wire-protocol default.
func (h *Handler) EffectiveProtocolVersion() int {
	if h == nil || h.handlerState == nil || h.protocolVersion == 0 {
		return int(protocol.DefaultProtocolVersion)
	}
	return h.protocolVersion
}

func (h *Handler) durationSuffix(total, cache, ldap time.Duration) string {
	if h == nil || h.handlerState == nil || !h.logCallDuration.Load() {
		return ""
	}
	return fmt.Sprintf(" [duration: total=%dms cache=%dms ldap=%dms]", total.Milliseconds(), cache.Milliseconds(), ldap.Milliseconds())
}

func (h *Handler) memberNormalizationSuffix(d time.Duration) string {
	if h == nil || h.handlerState == nil || !h.logCallDuration.Load() {
		return ""
	}
	return fmt.Sprintf(" [members=%dms]", d.Milliseconds())
}

func isExcludedUserName(username string) bool {
	return strings.EqualFold(strings.TrimSpace(username), "root")
}

func isExcludedGroupName(groupname string) bool {
	return isExcludedUserName(groupname)
}

func isExcludedUserInfo(user *ldapclient.UserInfo) bool {
	if user == nil {
		return false
	}
	return ldapattr.ValidatePOSIXID(user.UID, "uidNumber") != nil ||
		ldapattr.ValidatePOSIXID(user.GID, "gidNumber") != nil || isExcludedUserName(user.Username)
}

func isExcludedGroupInfo(group *ldapclient.GroupInfo) bool {
	if group == nil {
		return false
	}
	return ldapattr.ValidatePOSIXID(group.GID, "gidNumber") != nil || isExcludedGroupName(group.Name)
}

func excludedUserNotFoundError() error {
	return errExcludedUserNotFound
}

func excludedGroupNotFoundError() error {
	return errExcludedGroupNotFound
}

func filterSlice[T any](items []T, exclude func(T) bool) []T {
	if len(items) == 0 {
		return items
	}
	firstDrop := -1
	for i, item := range items {
		if exclude(item) {
			firstDrop = i
			break
		}
	}
	if firstDrop < 0 {
		return items
	}
	filtered := make([]T, firstDrop, len(items)-1)
	copy(filtered, items[:firstDrop])
	for _, item := range items[firstDrop+1:] {
		if !exclude(item) {
			filtered = append(filtered, item)
		}
	}
	return filtered
}

func filterExcludedUsers(users []*ldapclient.UserInfo) []*ldapclient.UserInfo {
	return filterSlice(users, isExcludedUserInfo)
}

func filterExcludedUsersForList(users []*ldapclient.UserInfo) []*ldapclient.UserInfo {
	return filterSlice(users, func(user *ldapclient.UserInfo) bool {
		return user == nil || isExcludedUserName(user.Username)
	})
}

func filterExcludedGroups(groups []*ldapclient.GroupInfo) []*ldapclient.GroupInfo {
	return filterSlice(groups, isExcludedGroupInfo)
}

func filterExcludedGroupsForList(groups []*ldapclient.GroupInfo) []*ldapclient.GroupInfo {
	return filterSlice(groups, func(group *ldapclient.GroupInfo) bool {
		return group == nil || isExcludedGroupName(group.Name)
	})
}

func filterExcludedGIDs(gids []uint32) []uint32 {
	return filterSlice(gids, func(gid uint32) bool { return gid == 0 })
}

func (h *Handler) normalizeGroupMembers(members []string) []string {
	if len(members) == 0 {
		return nil
	}

	normalized := make([]string, 0, len(members))
	for _, member := range members {
		if sam := h.normalizeGroupMember(member); sam != "" {
			normalized = append(normalized, sam)
		}
	}

	return normalized
}

func membersNeedRefresh(members []string) bool {
	if len(members) == 0 {
		return false
	}
	for _, member := range members {
		if strings.TrimSpace(member) != "" {
			return false
		}
	}
	return true
}

func (h *Handler) refreshGroupMembersIfNeeded(groupInfo *ldapclient.GroupInfo, cacheDur *time.Duration, ldapDur *time.Duration) *ldapclient.GroupInfo {
	if groupInfo == nil {
		return groupInfo
	}
	if !membersNeedRefresh(groupInfo.Members) || strings.TrimSpace(groupInfo.Name) == "" {
		return groupInfo
	}

	fullGroup, extraCacheDur, extraLDAPDur, err := h.getGroupByNameTimed(groupInfo.Name)
	if err != nil || fullGroup == nil {
		return groupInfo
	}
	if cacheDur != nil {
		*cacheDur += extraCacheDur
	}
	if ldapDur != nil {
		*ldapDur += extraLDAPDur
	}
	return fullGroup
}

func (h *Handler) normalizeGroupMember(member string) string {
	member = strings.TrimSpace(member)
	if member == "" {
		return ""
	}

	if !looksLikeLDAPDN(member) {
		if isLikelySAMAccountName(member) {
			return strings.ToLower(member)
		}
		return ""
	}

	if sam := h.lookupSAMAccountNameByDN(member); sam != "" {
		sam = strings.TrimSpace(sam)
		if isLikelySAMAccountName(sam) {
			return strings.ToLower(sam)
		}
	}

	return ""
}

func isLikelySAMAccountName(value string) bool {
	v := strings.TrimSpace(value)
	if v == "" {
		return false
	}
	if strings.ContainsAny(v, " ,=\\") {
		return false
	}
	return true
}

func looksLikeLDAPDN(value string) bool {
	return strings.Contains(value, "=") && strings.Contains(value, ",")
}

func (h *Handler) lookupSAMAccountNameByDN(dn string) string {
	if h == nil {
		return ""
	}
	if h.domainObj != nil {
		return h.domainObj.GetSAMAccountNameByDN(dn)
	}
	if h.adClient == nil {
		return ""
	}

	if rec, found, err := h.adClient.LDAPCacheState().LoadObjectRecordByDN(dn); err == nil && found {
		if vals := rec.Attributes["samaccountname"]; len(vals) > 0 {
			if sam := strings.TrimSpace(vals[0]); sam != "" {
				return sam
			}
		}
	}

	if h.adClient.LDAPConn() == nil {
		return ""
	}

	req := gldap.NewSearchRequest(
		dn,
		gldap.ScopeBaseObject,
		gldap.NeverDerefAliases,
		1,
		samLookupTimeLimitSec,
		false,
		"(objectClass=*)",
		[]string{schema.AttrSAMAccountName},
		nil,
	)

	sr, err := h.adClient.Search(req)
	if err != nil || len(sr.Entries) == 0 {
		return ""
	}

	return strings.TrimSpace(sr.Entries[0].GetAttributeValue(schema.AttrSAMAccountName))
}

// NewHandler creates a winbindd request handler backed by adClient and optional cfg.
func NewHandler(appLogger *logging.Logger, adClient *ldapclient.ADClient, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := &Handler{logger: appLogger, adClient: adClient, handlerState: &handlerState{
		domain:          domain,
		dnsDomain:       dnsDomain,
		protocolVersion: protocolVersion,
		config:          cfg,
		userListCache:   listReplyCache{ttl: legacyListCacheTTL},
		groupListCache:  listReplyCache{ttl: legacyListCacheTTL},
	}}
	return h
}

// NewDomainHandler constructs a production handler owned by a protected domain and authentication backend.
func NewDomainHandler(appLogger *logging.Logger, owner *domain.Domain, auth AuthBackend, netbios, dnsDomain string, version int, cfg *config.Config) (*Handler, error) {
	if owner == nil || auth == nil {
		return nil, errors.New("production handler requires Domain read ownership and an auth backend")
	}
	if cfg != nil {
		cfg = cfg.Snapshot()
	}
	handler := NewHandler(appLogger, nil, netbios, dnsDomain, version, cfg)
	handler.authBackend = auth
	handler.semantic = true
	handler.SetDomainObject(owner)
	if handler.queryErr != nil {
		return nil, handler.queryErr
	}
	return handler, nil
}

// HandleRequestContext dispatches one request using a deadline-bound domain and client scope.
func (h *Handler) HandleRequestContext(ctx context.Context, request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if h == nil {
		return nil, errors.New("winbind request handler is nil")
	}
	if ctx == nil {
		return nil, errors.New("request context is required")
	}
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("start winbind request: %w", err)
	}
	scoped := &Handler{logger: h.logger, handlerState: h.handlerState, queries: h.queries, queryErr: h.queryErr, requestCtx: ctx, semantic: h.semantic}
	if h.adClient != nil {
		scoped.adClient = h.adClient.WithContext(ctx)
	}
	if h.domainObj != nil {
		scoped.domainObj = h.domainObj.WithContext(ctx)
	}
	switch auth := h.authBackend.(type) {
	case *domain.Domain:
		scoped.authBackend = auth.WithContext(ctx)
	case *ldapclient.ADClient:
		scoped.authBackend = auth.WithContext(ctx)
	default:
		scoped.authBackend = auth
	}
	return scoped.HandleRequest(request)
}

// NewHandlerWithLDAP creates a new Handler with an injected LDAP client.
func NewHandlerWithLDAP(appLogger *logging.Logger, adClient *ldapclient.ADClient, ldapClient adldap.Client, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := NewHandler(appLogger, adClient, domain, dnsDomain, protocolVersion, cfg)
	h.ldapClient = ldapClient
	return h
}
