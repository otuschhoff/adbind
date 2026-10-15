// Package handlers implements request handling for winbindd protocol commands.
// It translates winbindd requests into LDAP queries and formats responses.
package handlers

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"

	gldap "github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/config"
	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	adldap "github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

// Handler implements the RequestHandler interface and processes winbindd commands.
// It connects to Active Directory via LDAP to fulfill requests.
type Handler struct {
	*handlerState
	adClient    *ldapclient.ADClient
	domainObj   *domain.Domain
	authBackend AuthBackend
	queries     *identityquery.Service
	queryErr    error
	requestCtx  context.Context
	semantic    bool
}

type AuthBackend interface {
	AuthenticateUser(username, password string) error
}

type handlerState struct {
	ldapClient      adldap.Client // Injected LDAP client (can be nil for backward compatibility)
	domain          string
	dnsDomain       string
	protocolVersion int
	config          *config.Config
	logCallDuration bool
	logCallStats    bool

	callStatsInterval  time.Duration
	callStatsMu        sync.Mutex
	callStats          map[uint32]*callAggregate
	callInFlight       map[*protocol.WinbinddRequest]callDurBreakdown
	callStatsStop      chan struct{}
	callStatsStartedAt time.Time
	callStatsLastAt    time.Time

	listUsersCacheMu        sync.Mutex
	listUsersCacheTTL       time.Duration
	listUsersCacheExpiresAt time.Time
	listUsersCachePayload   []byte
	listUsersCacheCount     uint32

	listGroupsCacheMu        sync.Mutex
	listGroupsCacheTTL       time.Duration
	listGroupsCacheExpiresAt time.Time
	listGroupsCachePayload   []byte
	listGroupsCacheCount     uint32
}

func (h *Handler) SetDomainObject(d *domain.Domain) {
	h.domainObj = d
	if h.semantic {
		h.queryErr = h.initializeQueryBoundary()
	}
}

func (h *Handler) SetLogCallDuration(enabled bool) {
	h.logCallDuration = enabled
}

func (h *Handler) EffectiveProtocolVersion() int {
	if h == nil || h.protocolVersion == 0 {
		return int(protocol.DefaultProtocolVersion)
	}
	return h.protocolVersion
}

func (h *Handler) durationSuffix(total, cache, ldap time.Duration) string {
	if !h.logCallDuration {
		return ""
	}
	return fmt.Sprintf(" [duration: total=%dms cache=%dms ldap=%dms]", total.Milliseconds(), cache.Milliseconds(), ldap.Milliseconds())
}

func (h *Handler) memberNormalizationSuffix(d time.Duration) string {
	if !h.logCallDuration {
		return ""
	}
	return fmt.Sprintf(" [members=%dms]", d.Milliseconds())
}

func isExcludedUserName(username string) bool {
	return strings.EqualFold(strings.TrimSpace(username), "root")
}

func isExcludedGroupName(groupname string) bool {
	return strings.EqualFold(strings.TrimSpace(groupname), "root")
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
	return fmt.Errorf("user not found: excluded root or invalid POSIX identity")
}

func excludedGroupNotFoundError() error {
	return fmt.Errorf("group not found: excluded root or invalid POSIX identity")
}

func filterExcludedUsers(users []*ldapclient.UserInfo) []*ldapclient.UserInfo {
	if len(users) == 0 {
		return users
	}
	filtered := make([]*ldapclient.UserInfo, 0, len(users))
	for _, user := range users {
		if isExcludedUserInfo(user) {
			continue
		}
		filtered = append(filtered, user)
	}
	return filtered
}

func filterExcludedUsersForList(users []*ldapclient.UserInfo) []*ldapclient.UserInfo {
	if len(users) == 0 {
		return users
	}
	filtered := make([]*ldapclient.UserInfo, 0, len(users))
	for _, user := range users {
		if user == nil {
			continue
		}
		if isExcludedUserName(user.Username) {
			continue
		}
		filtered = append(filtered, user)
	}
	return filtered
}

func filterExcludedGroups(groups []*ldapclient.GroupInfo) []*ldapclient.GroupInfo {
	if len(groups) == 0 {
		return groups
	}
	filtered := make([]*ldapclient.GroupInfo, 0, len(groups))
	for _, group := range groups {
		if isExcludedGroupInfo(group) {
			continue
		}
		filtered = append(filtered, group)
	}
	return filtered
}

func filterExcludedGroupsForList(groups []*ldapclient.GroupInfo) []*ldapclient.GroupInfo {
	if len(groups) == 0 {
		return groups
	}
	filtered := make([]*ldapclient.GroupInfo, 0, len(groups))
	for _, group := range groups {
		if group == nil {
			continue
		}
		if isExcludedGroupName(group.Name) {
			continue
		}
		filtered = append(filtered, group)
	}
	return filtered
}

func filterExcludedGIDs(gids []uint32) []uint32 {
	if len(gids) == 0 {
		return gids
	}
	filtered := make([]uint32, 0, len(gids))
	for _, gid := range gids {
		if gid == 0 {
			continue
		}
		filtered = append(filtered, gid)
	}
	return filtered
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
	if h.domainObj != nil {
		return h.domainObj.GetSAMAccountNameByDN(dn)
	}

	if rec, found, err := ldapcache.LoadObjectRecordByDN(dn); err == nil && found {
		if vals := rec.Attributes["samaccountname"]; len(vals) > 0 {
			if sam := strings.TrimSpace(vals[0]); sam != "" {
				return sam
			}
		}
	}

	if h.adClient == nil || h.adClient.LDAPConn() == nil {
		return ""
	}

	req := gldap.NewSearchRequest(
		dn,
		gldap.ScopeBaseObject,
		gldap.NeverDerefAliases,
		1,
		5,
		false,
		"(objectClass=*)",
		[]string{"sAMAccountName"},
		nil,
	)

	sr, err := h.adClient.Search(req)
	if err != nil || len(sr.Entries) == 0 {
		return ""
	}

	return strings.TrimSpace(sr.Entries[0].GetAttributeValue("sAMAccountName"))
}

type handlerBackend interface {
	GetNetbiosName() (string, error)
	GetDomainSID() (string, error)
	GetUserByName(username string) (*ldapclient.UserInfo, error)
	GetUserByUID(uid uint32) (*ldapclient.UserInfo, error)
	GetGroupByName(groupname string) (*ldapclient.GroupInfo, error)
	GetGroupByGID(gid uint32) (*ldapclient.GroupInfo, error)
	ListUsers() ([]*ldapclient.UserInfo, error)
	ListGroups() ([]*ldapclient.GroupInfo, error)
	GetUserGroups(username string) ([]uint32, error)
	GetUserBySID(sid string) (*ldapclient.UserInfo, error)
	GetUserSIDsBySID(sid string) ([]string, error)
	GetUserAliasSIDsBySID(sid string) ([]string, error)
	GetComputerSID(hostname string) (string, error)
	LookupSID(sid string) (name string, accountType int, err error)
	LookupName(name string) (sid string, accountType int, err error)
	SIDToUID(sid string) (uint32, error)
	SIDToGID(sid string) (uint32, error)
	UIDToSID(uid uint32) (string, error)
	GIDToSID(gid uint32) (string, error)
}

type domainBackend struct {
	domainObj *domain.Domain
}

func (b domainBackend) GetNetbiosName() (string, error) { return b.domainObj.GetNetbiosName() }
func (b domainBackend) GetDomainSID() (string, error) {
	sid, err := b.domainObj.GetDomainSID()
	if err != nil {
		return "", err
	}
	return string(sid), nil
}
func (b domainBackend) AuthenticateUser(username, password string) error {
	return b.domainObj.AuthenticateUser(username, password)
}
func (b domainBackend) GetUserByName(username string) (*ldapclient.UserInfo, error) {
	return b.domainObj.GetUser(username)
}
func (b domainBackend) GetUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	return b.domainObj.GetUserByUID(uid)
}
func (b domainBackend) GetGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	return b.domainObj.GetGroup(groupname)
}
func (b domainBackend) GetGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	return b.domainObj.GetGroupByGID(gid)
}
func (b domainBackend) ListUsers() ([]*ldapclient.UserInfo, error) { return b.domainObj.ListUsers() }
func (b domainBackend) ListGroups() ([]*ldapclient.GroupInfo, error) {
	return b.domainObj.ListGroups()
}
func (b domainBackend) GetUserGroups(username string) ([]uint32, error) {
	return b.domainObj.GetUserGroups(username)
}
func (b domainBackend) GetUserBySID(sid string) (*ldapclient.UserInfo, error) {
	return b.domainObj.GetUserBySID(sid)
}
func (b domainBackend) GetUserSIDsBySID(sid string) ([]string, error) {
	return b.domainObj.GetUserSIDsBySID(sid)
}
func (b domainBackend) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	return b.domainObj.GetUserAliasSIDsBySID(sid)
}
func (b domainBackend) GetComputerSID(hostname string) (string, error) {
	return b.domainObj.GetComputerSID(hostname)
}
func (b domainBackend) LookupSID(sid string) (name string, accountType int, err error) {
	return b.domainObj.LookupSID(sid)
}
func (b domainBackend) LookupName(name string) (sid string, accountType int, err error) {
	return b.domainObj.LookupName(name)
}
func (b domainBackend) SIDToUID(sid string) (uint32, error) { return b.domainObj.SIDToUID(sid) }
func (b domainBackend) SIDToGID(sid string) (uint32, error) { return b.domainObj.SIDToGID(sid) }
func (b domainBackend) UIDToSID(uid uint32) (string, error) { return b.domainObj.UIDToSID(uid) }
func (b domainBackend) GIDToSID(gid uint32) (string, error) { return b.domainObj.GIDToSID(gid) }

type adBackend struct {
	adClient   *ldapclient.ADClient
	ldapClient adldap.Client
}

func (b adBackend) GetNetbiosName() (string, error) { return b.adClient.GetNetbiosName() }
func (b adBackend) GetDomainSID() (string, error)   { return b.adClient.GetDomainSID() }
func (b adBackend) AuthenticateUser(username, password string) error {
	if b.ldapClient != nil {
		return b.ldapClient.Authenticate(username, password)
	}
	return b.adClient.AuthenticateUser(username, password)
}
func (b adBackend) GetUserByName(username string) (*ldapclient.UserInfo, error) {
	return b.adClient.GetUserByName(username)
}
func (b adBackend) GetUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	return b.adClient.GetUserByUID(uid)
}
func (b adBackend) GetGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	return b.adClient.GetGroupByName(groupname)
}
func (b adBackend) GetGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	return b.adClient.GetGroupByGID(gid)
}
func (b adBackend) ListUsers() ([]*ldapclient.UserInfo, error)   { return b.adClient.ListUsers() }
func (b adBackend) ListGroups() ([]*ldapclient.GroupInfo, error) { return b.adClient.ListGroups() }
func (b adBackend) GetUserGroups(username string) ([]uint32, error) {
	return b.adClient.GetUserGroups(username)
}
func (b adBackend) GetUserBySID(sid string) (*ldapclient.UserInfo, error) {
	return b.adClient.GetUserBySID(sid)
}
func (b adBackend) GetUserSIDsBySID(sid string) ([]string, error) {
	return b.adClient.GetUserSIDsBySID(sid)
}
func (b adBackend) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	return b.adClient.GetUserAliasSIDsBySID(sid)
}
func (b adBackend) GetComputerSID(hostname string) (string, error) {
	return b.adClient.GetComputerSID(hostname)
}
func (b adBackend) LookupSID(sid string) (name string, accountType int, err error) {
	return b.adClient.LookupSID(sid)
}
func (b adBackend) LookupName(name string) (sid string, accountType int, err error) {
	return b.adClient.LookupName(name)
}
func (b adBackend) SIDToUID(sid string) (uint32, error) { return b.adClient.SIDToUID(sid) }
func (b adBackend) SIDToGID(sid string) (uint32, error) { return b.adClient.SIDToGID(sid) }
func (b adBackend) UIDToSID(uid uint32) (string, error) { return b.adClient.UIDToSID(uid) }
func (b adBackend) GIDToSID(gid uint32) (string, error) { return b.adClient.GIDToSID(gid) }

func (h *Handler) backend() (handlerBackend, error) {
	if h.queryErr != nil {
		return nil, h.queryErr
	}
	if h.domainObj != nil {
		return domainBackend{domainObj: h.domainObj}, nil
	}
	if h.adClient != nil {
		return adBackend{adClient: h.adClient, ldapClient: h.ldapClient}, nil
	}
	if h.ldapClient != nil {
		return legacyBackend{Client: h.ldapClient}, nil
	}
	return nil, fmt.Errorf("no backend initialized")
}

type legacyBackend struct{ adldap.Client }

func (legacyBackend) GetNetbiosName() (string, error) {
	return "", fmt.Errorf("legacy facade has no domain metadata")
}
func (legacyBackend) GetDomainSID() (string, error) {
	return "", fmt.Errorf("legacy facade has no domain metadata")
}
func (legacyBackend) GetComputerSID(string) (string, error) {
	return "", fmt.Errorf("legacy facade has no computer SID query")
}
func (legacyBackend) GetUserSIDsBySID(string) ([]string, error) {
	return nil, fmt.Errorf("legacy facade has no expanded user SID query")
}
func (legacyBackend) GetUserAliasSIDsBySID(string) ([]string, error) {
	return nil, fmt.Errorf("legacy facade has no alias SID query")
}

// Helper methods route through a single backend selector.

func (h *Handler) getNetbiosName() (string, error) {
	if h.queries != nil {
		return h.queries.NetbiosName(h.readContext(), h.dnsDomain)
	}
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	return b.GetNetbiosName()
}

func (h *Handler) getDomainSID() (string, error) {
	if h.queries != nil {
		return h.queries.DomainSID(h.readContext(), h.dnsDomain)
	}
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	return b.GetDomainSID()
}

func (h *Handler) getUserByName(username string) (*ldapclient.UserInfo, error) {
	if h.queries != nil {
		return h.queries.UserByName(h.readContext(), username)
	}
	if isExcludedUserName(username) {
		return nil, excludedUserNotFoundError()
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	user, err := b.GetUserByName(username)
	if err != nil {
		return nil, err
	}
	if isExcludedUserInfo(user) {
		return nil, excludedUserNotFoundError()
	}
	return user, nil
}

func (h *Handler) getUserByNameTimed(username string) (*ldapclient.UserInfo, time.Duration, time.Duration, error) {
	if h.queries != nil {
		ctx, dur := h.timedQueryContext()
		user, err := h.queries.UserByName(ctx, username)
		return user, dur.Cache, dur.LDAP, err
	}
	if isExcludedUserName(username) {
		return nil, 0, 0, excludedUserNotFoundError()
	}
	if h.domainObj != nil {
		user, dur, err := h.domainObj.GetUserTimed(username)
		if err == nil && isExcludedUserInfo(user) {
			return nil, dur.Cache, dur.LDAP, excludedUserNotFoundError()
		}
		return user, dur.Cache, dur.LDAP, err
	}
	start := time.Now()
	user, err := h.getUserByName(username)
	return user, 0, time.Since(start), err
}

func (h *Handler) getUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	if h.queries != nil && uid != 0 {
		return h.queries.UserByUID(h.readContext(), uid)
	}
	if uid == 0 {
		return nil, excludedUserNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return nil, err
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	user, err := b.GetUserByUID(uid)
	if err != nil {
		return nil, err
	}
	if isExcludedUserInfo(user) {
		return nil, excludedUserNotFoundError()
	}
	return user, nil
}

func (h *Handler) getUserByUIDTimed(uid uint32) (*ldapclient.UserInfo, time.Duration, time.Duration, error) {
	if h.queries != nil && uid != 0 {
		ctx, dur := h.timedQueryContext()
		user, err := h.queries.UserByUID(ctx, uid)
		return user, dur.Cache, dur.LDAP, err
	}
	if uid == 0 {
		return nil, 0, 0, excludedUserNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return nil, 0, 0, err
	}
	if h.domainObj != nil {
		user, dur, err := h.domainObj.GetUserByUIDTimed(uid)
		if err == nil && isExcludedUserInfo(user) {
			return nil, dur.Cache, dur.LDAP, excludedUserNotFoundError()
		}
		return user, dur.Cache, dur.LDAP, err
	}
	start := time.Now()
	user, err := h.getUserByUID(uid)
	return user, 0, time.Since(start), err
}

func (h *Handler) getGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	if h.queries != nil {
		return h.queries.GroupByName(h.readContext(), groupname)
	}
	if isExcludedGroupName(groupname) {
		return nil, excludedGroupNotFoundError()
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	group, err := b.GetGroupByName(groupname)
	if err != nil {
		return nil, err
	}
	if isExcludedGroupInfo(group) {
		return nil, excludedGroupNotFoundError()
	}
	return group, nil
}

func (h *Handler) getGroupByNameTimed(groupname string) (*ldapclient.GroupInfo, time.Duration, time.Duration, error) {
	if h.queries != nil {
		ctx, dur := h.timedQueryContext()
		group, err := h.queries.GroupByName(ctx, groupname)
		return group, dur.Cache, dur.LDAP, err
	}
	if isExcludedGroupName(groupname) {
		return nil, 0, 0, excludedGroupNotFoundError()
	}
	if h.domainObj != nil {
		grp, dur, err := h.domainObj.GetGroupTimed(groupname)
		if err == nil && isExcludedGroupInfo(grp) {
			return nil, dur.Cache, dur.LDAP, excludedGroupNotFoundError()
		}
		return grp, dur.Cache, dur.LDAP, err
	}
	start := time.Now()
	grp, err := h.getGroupByName(groupname)
	return grp, 0, time.Since(start), err
}

func (h *Handler) getGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	if h.queries != nil && gid != 0 {
		return h.queries.GroupByGID(h.readContext(), gid)
	}
	if gid == 0 {
		return nil, excludedGroupNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return nil, err
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("neither ADClient nor ldapClient initialized")
	}
	group, err := b.GetGroupByGID(gid)
	if err != nil {
		return nil, err
	}
	if isExcludedGroupInfo(group) {
		return nil, excludedGroupNotFoundError()
	}
	return group, nil
}

func (h *Handler) getGroupByGIDTimed(gid uint32) (*ldapclient.GroupInfo, time.Duration, time.Duration, error) {
	if h.queries != nil && gid != 0 {
		ctx, dur := h.timedQueryContext()
		group, err := h.queries.GroupByGID(ctx, gid)
		return group, dur.Cache, dur.LDAP, err
	}
	if gid == 0 {
		return nil, 0, 0, excludedGroupNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return nil, 0, 0, err
	}
	if h.domainObj != nil {
		grp, dur, err := h.domainObj.GetGroupByGIDTimed(gid)
		if err == nil && isExcludedGroupInfo(grp) {
			return nil, dur.Cache, dur.LDAP, excludedGroupNotFoundError()
		}
		return grp, dur.Cache, dur.LDAP, err
	}
	start := time.Now()
	grp, err := h.getGroupByGID(gid)
	return grp, 0, time.Since(start), err
}

func (h *Handler) authenticateUser(username, password string) error {
	if h.authBackend != nil {
		return h.authBackend.AuthenticateUser(username, password)
	}
	if h.ldapClient != nil {
		return h.ldapClient.Authenticate(username, password)
	}
	if h.domainObj != nil {
		return h.domainObj.AuthenticateUser(username, password)
	}
	if h.adClient != nil {
		return h.adClient.AuthenticateUser(username, password)
	}
	return fmt.Errorf("no auth backend initialized")
}

func (h *Handler) listUsers() ([]*ldapclient.UserInfo, error) {
	if h.queries != nil {
		names, err := h.queries.UserNames(h.readContext())
		return userNameRecords(names), err
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	users, err := b.ListUsers()
	if err != nil {
		return nil, err
	}
	return filterExcludedUsersForList(users), nil
}

func (h *Handler) listUsersTimed() ([]*ldapclient.UserInfo, time.Duration, time.Duration, error) {
	if h.queries != nil {
		ctx, durations := h.timedQueryContext()
		names, err := h.queries.UserNames(ctx)
		return userNameRecords(names), durations.Cache, durations.LDAP, err
	}
	if h.domainObj != nil {
		users, dur, err := h.domainObj.ListUsersTimed()
		return filterExcludedUsersForList(users), dur.Cache, dur.LDAP, err
	}
	start := time.Now()
	users, err := h.listUsers()
	return users, 0, time.Since(start), err
}

func (h *Handler) listUsersCacheGet() (*protocol.WinbinddResponse, bool) {
	if h.queries != nil {
		return nil, false
	}
	h.listUsersCacheMu.Lock()
	defer h.listUsersCacheMu.Unlock()

	if h.listUsersCacheTTL <= 0 {
		return nil, false
	}
	if h.listUsersCacheExpiresAt.IsZero() || time.Now().After(h.listUsersCacheExpiresAt) {
		h.listUsersCachePayload = nil
		h.listUsersCacheCount = 0
		h.listUsersCacheExpiresAt = time.Time{}
		return nil, false
	}
	if len(h.listUsersCachePayload) == 0 {
		return nil, false
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     append([]byte(nil), h.listUsersCachePayload...),
	}
	binary.LittleEndian.PutUint32(resp.Data[0:4], h.listUsersCacheCount)
	return resp, true
}

func (h *Handler) listUsersCacheSet(payload []byte, count uint32) {
	if h.queries != nil {
		return
	}
	h.listUsersCacheMu.Lock()
	defer h.listUsersCacheMu.Unlock()

	if h.listUsersCacheTTL <= 0 {
		return
	}
	h.listUsersCachePayload = append(h.listUsersCachePayload[:0], payload...)
	h.listUsersCacheCount = count
	h.listUsersCacheExpiresAt = time.Now().Add(h.listUsersCacheTTL)
}

func (h *Handler) listGroups() ([]*ldapclient.GroupInfo, error) {
	if h.queries != nil {
		names, err := h.queries.GroupNames(h.readContext())
		return groupNameRecords(names), err
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	groups, err := b.ListGroups()
	if err != nil {
		return nil, err
	}
	return filterExcludedGroupsForList(groups), nil
}

func (h *Handler) listGroupsTimed() ([]*ldapclient.GroupInfo, time.Duration, time.Duration, error) {
	if h.queries != nil {
		ctx, durations := h.timedQueryContext()
		names, err := h.queries.GroupNames(ctx)
		return groupNameRecords(names), durations.Cache, durations.LDAP, err
	}
	if h.domainObj != nil {
		groups, dur, err := h.domainObj.ListGroupsTimed()
		return filterExcludedGroupsForList(groups), dur.Cache, dur.LDAP, err
	}
	start := time.Now()
	groups, err := h.listGroups()
	return groups, 0, time.Since(start), err
}

func (h *Handler) listGroupsCacheGet() (*protocol.WinbinddResponse, bool) {
	if h.queries != nil {
		return nil, false
	}
	h.listGroupsCacheMu.Lock()
	defer h.listGroupsCacheMu.Unlock()

	if h.listGroupsCacheTTL <= 0 {
		return nil, false
	}
	if h.listGroupsCacheExpiresAt.IsZero() || time.Now().After(h.listGroupsCacheExpiresAt) {
		h.listGroupsCachePayload = nil
		h.listGroupsCacheCount = 0
		h.listGroupsCacheExpiresAt = time.Time{}
		return nil, false
	}
	if len(h.listGroupsCachePayload) == 0 {
		return nil, false
	}

	resp := &protocol.WinbinddResponse{
		Result:        protocol.WINBINDD_OK,
		StructVersion: 2,
		ExtraData:     append([]byte(nil), h.listGroupsCachePayload...),
	}
	binary.LittleEndian.PutUint32(resp.Data[0:4], h.listGroupsCacheCount)
	return resp, true
}

func (h *Handler) listGroupsCacheSet(payload []byte, count uint32) {
	if h.queries != nil {
		return
	}
	h.listGroupsCacheMu.Lock()
	defer h.listGroupsCacheMu.Unlock()

	if h.listGroupsCacheTTL <= 0 {
		return
	}
	h.listGroupsCachePayload = append(h.listGroupsCachePayload[:0], payload...)
	h.listGroupsCacheCount = count
	h.listGroupsCacheExpiresAt = time.Now().Add(h.listGroupsCacheTTL)
}

func (h *Handler) getUserGroups(username string) ([]uint32, error) {
	if h.queries != nil {
		membership, err := h.queries.Groups(h.readContext(), username)
		if err != nil {
			return nil, err
		}
		return membership.Supplementary, nil
	}
	if isExcludedUserName(username) {
		return []uint32{}, nil
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	gids, err := b.GetUserGroups(username)
	if err != nil {
		return nil, err
	}
	return filterExcludedGIDs(gids), nil
}

func (h *Handler) getUserGroupsTimed(username string) ([]uint32, time.Duration, time.Duration, error) {
	if h.queries != nil {
		ctx, dur := h.timedQueryContext()
		membership, err := h.queries.Groups(ctx, username)
		if err != nil {
			return nil, dur.Cache, dur.LDAP, err
		}
		return membership.Supplementary, dur.Cache, dur.LDAP, nil
	}
	if isExcludedUserName(username) {
		return []uint32{}, 0, 0, nil
	}
	if h.domainObj != nil {
		gids, dur, err := h.domainObj.GetUserGroupsTimed(username)
		return filterExcludedGIDs(gids), dur.Cache, dur.LDAP, err
	}
	start := time.Now()
	gids, err := h.getUserGroups(username)
	return gids, 0, time.Since(start), err
}

func (h *Handler) getUserBySID(sid string) (*ldapclient.UserInfo, error) {
	if h.queries != nil {
		return h.queries.UserBySID(h.readContext(), sid)
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	user, err := b.GetUserBySID(sid)
	if err != nil {
		return nil, err
	}
	if isExcludedUserInfo(user) {
		return nil, excludedUserNotFoundError()
	}
	return user, nil
}

func (h *Handler) getUserSIDsBySID(sid string) ([]string, error) {
	if h.queries != nil {
		return h.queries.SIDs(h.readContext(), sid, identityquery.TokenSIDs)
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.GetUserSIDsBySID(sid)
}

func (h *Handler) getUserAliasSIDsBySID(sid string) ([]string, error) {
	if h.queries != nil {
		return h.queries.SIDs(h.readContext(), sid, identityquery.AliasSIDs)
	}
	b, err := h.backend()
	if err != nil {
		return nil, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.GetUserAliasSIDsBySID(sid)
}

func (h *Handler) getComputerSID(hostname string) (string, error) {
	if h.queries != nil {
		return h.queries.ComputerSID(h.readContext(), h.dnsDomain, hostname)
	}
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("no domain object or AD client initialized")
	}
	return b.GetComputerSID(hostname)
}

func (h *Handler) lookupSID(sid string) (name string, accountType int, err error) {
	if h.queries != nil {
		account, err := h.queries.LookupSID(h.readContext(), sid)
		return account.Name, int(account.Kind), err
	}
	b, err := h.backend()
	if err != nil {
		return "", 0, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.LookupSID(sid)
}

func (h *Handler) lookupName(name string) (sid string, accountType int, err error) {
	if h.queries != nil {
		account, err := h.queries.LookupName(h.readContext(), name)
		return account.SID, int(account.Kind), err
	}
	b, err := h.backend()
	if err != nil {
		return "", 0, fmt.Errorf("no domain object or AD client initialized")
	}
	return b.LookupName(name)
}

func (h *Handler) sidToUID(sid string) (uint32, error) {
	if h.queries != nil {
		id, err := h.queries.SIDToUnixID(h.readContext(), sid, identityquery.User)
		return id.Value, err
	}
	b, err := h.backend()
	if err != nil {
		return 0, fmt.Errorf("no domain object or AD client initialized")
	}
	uid, err := b.SIDToUID(sid)
	if err != nil {
		return 0, err
	}
	if uid == 0 {
		return 0, excludedUserNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return 0, err
	}
	return uid, nil
}

func (h *Handler) sidToGID(sid string) (uint32, error) {
	if h.queries != nil {
		id, err := h.queries.SIDToUnixID(h.readContext(), sid, identityquery.Group)
		return id.Value, err
	}
	b, err := h.backend()
	if err != nil {
		return 0, fmt.Errorf("no domain object or AD client initialized")
	}
	gid, err := b.SIDToGID(sid)
	if err != nil {
		return 0, err
	}
	if gid == 0 {
		return 0, excludedGroupNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return 0, err
	}
	return gid, nil
}

func (h *Handler) uidToSID(uid uint32) (string, error) {
	if h.queries != nil && uid != 0 {
		return h.queries.UnixIDToSID(h.readContext(), identityquery.UnixID{Value: uid, Kind: identityquery.User})
	}
	if uid == 0 {
		return "", excludedUserNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return "", err
	}
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("no domain object or AD client initialized")
	}
	return b.UIDToSID(uid)
}

func (h *Handler) gidToSID(gid uint32) (string, error) {
	if h.queries != nil && gid != 0 {
		return h.queries.UnixIDToSID(h.readContext(), identityquery.UnixID{Value: gid, Kind: identityquery.Group})
	}
	if gid == 0 {
		return "", excludedGroupNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return "", err
	}
	b, err := h.backend()
	if err != nil {
		return "", fmt.Errorf("no domain object or AD client initialized")
	}
	return b.GIDToSID(gid)
}

// NewHandler is the legacy/replay constructor. Production uses NewDomainHandler.
func NewHandler(adClient *ldapclient.ADClient, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := &Handler{adClient: adClient, handlerState: &handlerState{
		domain:             domain,
		dnsDomain:          dnsDomain,
		protocolVersion:    protocolVersion,
		config:             cfg,
		listUsersCacheTTL:  30 * time.Second,
		listGroupsCacheTTL: 30 * time.Second,
	}}
	return h
}

func NewDomainHandler(owner *domain.Domain, auth AuthBackend, netbios, dnsDomain string, version int, cfg *config.Config) (*Handler, error) {
	if owner == nil || auth == nil {
		return nil, fmt.Errorf("production handler requires Domain read ownership and an auth backend")
	}
	if cfg != nil {
		cfg = cfg.Snapshot()
	}
	handler := NewHandler(nil, netbios, dnsDomain, version, cfg)
	handler.authBackend = auth
	handler.semantic = true
	handler.SetDomainObject(owner)
	if handler.queryErr != nil {
		return nil, handler.queryErr
	}
	return handler, nil
}

func (h *Handler) HandleRequestContext(ctx context.Context, request *protocol.WinbinddRequest) (*protocol.WinbinddResponse, error) {
	if ctx == nil {
		return nil, fmt.Errorf("request context is required")
	}
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	scoped := &Handler{handlerState: h.handlerState, queries: h.queries, queryErr: h.queryErr, requestCtx: ctx, semantic: h.semantic}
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
func NewHandlerWithLDAP(adClient *ldapclient.ADClient, ldapClient adldap.Client, domain, dnsDomain string, protocolVersion int, cfg *config.Config) *Handler {
	h := NewHandler(adClient, domain, dnsDomain, protocolVersion, cfg)
	h.ldapClient = ldapClient
	return h
}
