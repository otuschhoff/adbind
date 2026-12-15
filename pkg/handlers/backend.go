package handlers

import (
	"errors"
	"fmt"
	"time"

	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	adldap "github.com/otuschhoff/adbind/pkg/ldap"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

type handlerBackend interface {
	domainReads
	GetDomainSID() (string, error)
	GetUserByName(username string) (*ldapclient.UserInfo, error)
	GetGroupByName(groupname string) (*ldapclient.GroupInfo, error)
}

type domainUserReads interface {
	GetUserByUID(uid uint32) (*ldapclient.UserInfo, error)
	ListUsers() ([]*ldapclient.UserInfo, error)
	GetUserBySID(sid string) (*ldapclient.UserInfo, error)
	GetUserSIDsBySID(sid string) ([]string, error)
	GetUserAliasSIDsBySID(sid string) ([]string, error)
}

type domainGroupReads interface {
	GetGroupByGID(gid uint32) (*ldapclient.GroupInfo, error)
	ListGroups() ([]*ldapclient.GroupInfo, error)
	GetUserGroups(username string) ([]uint32, error)
}

// These reads forward unchanged. Keep the full Domain out of the promoted
// method set so backend assertions cannot discover additional capabilities.
type domainReads interface {
	domainUserReads
	domainGroupReads
	adldap.SIDResolver
	GetNetbiosName() (string, error)
	GetComputerSID(hostname string) (string, error)
}

type domainBackend struct {
	domainReads
	domainObj *domain.Domain
}

func newDomainBackend(d *domain.Domain) domainBackend {
	return domainBackend{domainReads: d, domainObj: d}
}

func (b domainBackend) GetDomainSID() (string, error) {
	sid, err := b.domainObj.GetDomainSID()
	if err != nil {
		return "", fmt.Errorf("read domain sid metadata: %w", err)
	}
	return string(sid), nil
}

func (b domainBackend) GetUserByName(username string) (*ldapclient.UserInfo, error) {
	user, err := b.domainObj.GetUser(username)
	if err != nil {
		return user, fmt.Errorf("look up domain user by name: %w", err)
	}
	return user, nil
}

func (b domainBackend) GetGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	group, err := b.domainObj.GetGroup(groupname)
	if err != nil {
		return group, fmt.Errorf("look up domain group by name: %w", err)
	}
	return group, nil
}

// Expose only reads, not the underlying client's authentication methods.
type readBackend struct{ handlerBackend }

func (h *Handler) backend() (readBackend, error) {
	if h.queryErr != nil {
		return readBackend{}, h.queryErr
	}
	if h.domainObj != nil {
		return readBackend{newDomainBackend(h.domainObj)}, nil
	}
	if h.adClient != nil {
		return readBackend{h.adClient}, nil
	}
	if h.ldapClient != nil {
		return readBackend{legacyBackend{Client: h.ldapClient}}, nil
	}
	return readBackend{}, errors.New("no backend initialized")
}

type legacyBackend struct{ adldap.Client }

func (legacyBackend) GetNetbiosName() (string, error) {
	return "", errors.New("legacy facade has no domain metadata")
}

func (legacyBackend) GetDomainSID() (string, error) {
	return "", errors.New("legacy facade has no domain metadata")
}

func (legacyBackend) GetComputerSID(string) (string, error) {
	return "", errors.New("legacy facade has no computer SID query")
}

func (legacyBackend) GetUserSIDsBySID(string) ([]string, error) {
	return nil, errors.New("legacy facade has no expanded user SID query")
}

func (legacyBackend) GetUserAliasSIDsBySID(string) ([]string, error) {
	return nil, errors.New("legacy facade has no alias SID query")
}

// Helper methods route through a single backend selector.

func (h *Handler) getNetbiosName() (string, error) {
	if h.queries != nil {
		name, err := h.queries.NetbiosName(h.readContext(), h.dnsDomain)
		if err != nil {
			return name, fmt.Errorf("query NetBIOS domain metadata: %w", err)
		}
		return name, nil
	}
	b, err := h.backend()
	if err != nil {
		return "", errors.New("neither ADClient nor ldapClient initialized")
	}
	name, err := b.GetNetbiosName()
	if err != nil {
		return name, fmt.Errorf("read backend NetBIOS domain metadata: %w", err)
	}
	return name, nil
}

func (h *Handler) getDomainSID() (string, error) {
	if h.queries != nil {
		sid, err := h.queries.DomainSID(h.readContext(), h.dnsDomain)
		if err != nil {
			return sid, fmt.Errorf("query domain SID metadata: %w", err)
		}
		return sid, nil
	}
	b, err := h.backend()
	if err != nil {
		return "", errors.New("neither ADClient nor ldapClient initialized")
	}
	sid, err := b.GetDomainSID()
	if err != nil {
		return sid, fmt.Errorf("read backend domain SID metadata: %w", err)
	}
	return sid, nil
}

func (h *Handler) getUserByName(username string) (*ldapclient.UserInfo, error) {
	return h.lookupUserByName(username, nil)
}

func (h *Handler) getUserByNameTimed(username string) (*ldapclient.UserInfo, time.Duration, time.Duration, error) {
	var dur domain.CallDurations
	user, err := h.lookupUserByName(username, &dur)
	if user == nil && err == nil {
		err = errors.New("user lookup returned no record")
	}
	return user, dur.Cache, dur.LDAP, err
}

func (h *Handler) lookupUserByName(username string, dur *domain.CallDurations) (*ldapclient.UserInfo, error) {
	if h.queries != nil {
		return h.queries.UserByName(h.queryContext(dur), username) //nolint:wrapcheck // Preserve the typed lookup error unchanged.
	}
	if isExcludedUserName(username) {
		return nil, excludedUserNotFoundError()
	}
	if dur != nil && h.domainObj != nil {
		user, elapsed, err := h.domainObj.GetUserTimed(username)
		*dur = elapsed
		if err == nil && isExcludedUserInfo(user) {
			return nil, excludedUserNotFoundError()
		}
		return user, err //nolint:wrapcheck // Preserve legacy lookup errors and partial results.
	}
	if dur != nil {
		start := time.Now()
		defer func() { dur.LDAP = time.Since(start) }()
	}
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("neither ADClient nor ldapClient initialized")
	}
	user, err := b.GetUserByName(username)
	if err != nil {
		return nil, fmt.Errorf("resolve user by name: %w", err)
	}
	if isExcludedUserInfo(user) {
		return nil, excludedUserNotFoundError()
	}
	return user, nil
}

func (h *Handler) legacyUserByUID(uid uint32) (*ldapclient.UserInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("neither ADClient nor ldapClient initialized")
	}
	user, err := b.GetUserByUID(uid)
	if err != nil {
		return nil, fmt.Errorf("resolve user by UID: %w", err)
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
		if err != nil {
			return user, dur.Cache, dur.LDAP, fmt.Errorf("query user by UID: %w", err)
		}
		return user, dur.Cache, dur.LDAP, nil
	}
	if uid == 0 {
		return nil, 0, 0, excludedUserNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return nil, 0, 0, fmt.Errorf("validate user UID: %w", err)
	}
	if h.domainObj != nil {
		user, dur, err := h.domainObj.GetUserByUIDTimed(uid)
		if err == nil && isExcludedUserInfo(user) {
			return nil, dur.Cache, dur.LDAP, excludedUserNotFoundError()
		}
		if err != nil {
			return user, dur.Cache, dur.LDAP, fmt.Errorf("resolve user by UID with timings: %w", err)
		}
		return user, dur.Cache, dur.LDAP, nil
	}
	start := time.Now()
	user, err := h.legacyUserByUID(uid)
	return user, 0, time.Since(start), err
}

func (h *Handler) getGroupByName(groupname string) (*ldapclient.GroupInfo, error) {
	return h.lookupGroupByName(groupname, nil)
}

func (h *Handler) getGroupByNameTimed(groupname string) (*ldapclient.GroupInfo, time.Duration, time.Duration, error) {
	var dur domain.CallDurations
	group, err := h.lookupGroupByName(groupname, &dur)
	if group == nil && err == nil {
		err = errors.New("group lookup returned no record")
	}
	return group, dur.Cache, dur.LDAP, err
}

func (h *Handler) lookupGroupByName(groupname string, dur *domain.CallDurations) (*ldapclient.GroupInfo, error) {
	if h.queries != nil {
		return h.queries.GroupByName(h.queryContext(dur), groupname) //nolint:wrapcheck // Preserve the typed lookup error unchanged.
	}
	if isExcludedGroupName(groupname) {
		return nil, excludedGroupNotFoundError()
	}
	if dur != nil && h.domainObj != nil {
		group, elapsed, err := h.domainObj.GetGroupTimed(groupname)
		*dur = elapsed
		if err == nil && isExcludedGroupInfo(group) {
			return nil, excludedGroupNotFoundError()
		}
		return group, err //nolint:wrapcheck // Preserve legacy lookup errors and partial results.
	}
	if dur != nil {
		start := time.Now()
		defer func() { dur.LDAP = time.Since(start) }()
	}
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("neither ADClient nor ldapClient initialized")
	}
	group, err := b.GetGroupByName(groupname)
	if err != nil {
		return nil, fmt.Errorf("resolve group by name: %w", err)
	}
	if isExcludedGroupInfo(group) {
		return nil, excludedGroupNotFoundError()
	}
	return group, nil
}

func (h *Handler) legacyGroupByGID(gid uint32) (*ldapclient.GroupInfo, error) {
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("neither ADClient nor ldapClient initialized")
	}
	group, err := b.GetGroupByGID(gid)
	if err != nil {
		return nil, fmt.Errorf("resolve group by GID: %w", err)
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
		if err != nil {
			return group, dur.Cache, dur.LDAP, fmt.Errorf("query group by GID: %w", err)
		}
		return group, dur.Cache, dur.LDAP, nil
	}
	if gid == 0 {
		return nil, 0, 0, excludedGroupNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return nil, 0, 0, fmt.Errorf("validate group GID: %w", err)
	}
	if h.domainObj != nil {
		grp, dur, err := h.domainObj.GetGroupByGIDTimed(gid)
		if err == nil && isExcludedGroupInfo(grp) {
			return nil, dur.Cache, dur.LDAP, excludedGroupNotFoundError()
		}
		if err != nil {
			return grp, dur.Cache, dur.LDAP, fmt.Errorf("resolve group by GID with timings: %w", err)
		}
		return grp, dur.Cache, dur.LDAP, nil
	}
	start := time.Now()
	grp, err := h.legacyGroupByGID(gid)
	return grp, 0, time.Since(start), err
}

func (h *Handler) authenticateUser(username, password string) error {
	var err error
	switch {
	case h.authBackend != nil:
		err = h.authBackend.AuthenticateUser(username, password)
	case h.ldapClient != nil:
		err = h.ldapClient.Authenticate(username, password)
	case h.domainObj != nil:
		err = h.domainObj.AuthenticateUser(username, password)
	case h.adClient != nil:
		err = h.adClient.AuthenticateUser(username, password)
	default:
		return errors.New("no auth backend initialized")
	}
	if err != nil {
		return fmt.Errorf("authenticate with selected backend: %w", err)
	}
	return nil
}

func (h *Handler) listUsers() ([]*ldapclient.UserInfo, error) {
	if h.queries != nil {
		names, err := h.queries.UserNames(h.readContext())
		return userNameRecords(names), err
	}
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("no domain object or AD client initialized")
	}
	users, err := b.ListUsers()
	if err != nil {
		return nil, fmt.Errorf("list backend users: %w", err)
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
	return h.userListCache.get()
}

func (h *Handler) listUsersCacheSet(payload []byte, count uint32) {
	if h.queries != nil {
		return
	}
	h.userListCache.set(payload, count)
}

func (h *Handler) listGroups() ([]*ldapclient.GroupInfo, error) {
	if h.queries != nil {
		names, err := h.queries.GroupNames(h.readContext())
		return groupNameRecords(names), err
	}
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("no domain object or AD client initialized")
	}
	groups, err := b.ListGroups()
	if err != nil {
		return nil, fmt.Errorf("list backend groups: %w", err)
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
	return h.groupListCache.get()
}

func (h *Handler) listGroupsCacheSet(payload []byte, count uint32) {
	if h.queries != nil {
		return
	}
	h.groupListCache.set(payload, count)
}

func (h *Handler) getUserGroups(username string) ([]uint32, error) {
	if h.queries != nil {
		membership, err := h.queries.Groups(h.readContext(), username)
		if err != nil {
			return nil, fmt.Errorf("query supplementary group IDs: %w", err)
		}
		return membership.Supplementary, nil
	}
	if isExcludedUserName(username) {
		return []uint32{}, nil
	}
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("no domain object or AD client initialized")
	}
	gids, err := b.GetUserGroups(username)
	if err != nil {
		return nil, fmt.Errorf("read backend supplementary group IDs: %w", err)
	}
	return filterExcludedGIDs(gids), nil
}

func (h *Handler) getUserGroupsTimed(username string) ([]uint32, time.Duration, time.Duration, error) {
	if h.queries != nil {
		ctx, dur := h.timedQueryContext()
		membership, err := h.queries.Groups(ctx, username)
		if err != nil {
			return nil, dur.Cache, dur.LDAP, fmt.Errorf("query supplementary group IDs with timings: %w", err)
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
		user, err := h.queries.UserBySID(h.readContext(), sid)
		if err != nil {
			return user, fmt.Errorf("query user by SID: %w", err)
		}
		return user, nil
	}
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("no domain object or AD client initialized")
	}
	user, err := b.GetUserBySID(sid)
	if err != nil {
		return nil, fmt.Errorf("resolve backend user by SID: %w", err)
	}
	if isExcludedUserInfo(user) {
		return nil, excludedUserNotFoundError()
	}
	return user, nil
}

func (h *Handler) getUserSIDsBySID(sid string) ([]string, error) {
	if h.queries != nil {
		sids, err := h.queries.SIDs(h.readContext(), sid, identityquery.TokenSIDs)
		if err != nil {
			return sids, fmt.Errorf("query user token SIDs: %w", err)
		}
		return sids, nil
	}
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("no domain object or AD client initialized")
	}
	sids, err := b.GetUserSIDsBySID(sid)
	if err != nil {
		return sids, fmt.Errorf("read backend user token SIDs: %w", err)
	}
	return sids, nil
}

func (h *Handler) getUserAliasSIDsBySID(sid string) ([]string, error) {
	if h.queries != nil {
		sids, err := h.queries.SIDs(h.readContext(), sid, identityquery.AliasSIDs)
		if err != nil {
			return sids, fmt.Errorf("query user alias SIDs: %w", err)
		}
		return sids, nil
	}
	b, err := h.backend()
	if err != nil {
		return nil, errors.New("no domain object or AD client initialized")
	}
	sids, err := b.GetUserAliasSIDsBySID(sid)
	if err != nil {
		return sids, fmt.Errorf("read backend user alias SIDs: %w", err)
	}
	return sids, nil
}

func (h *Handler) lookupSID(sid string) (string, int, error) {
	if h.queries != nil {
		account, lookupErr := h.queries.LookupSID(h.readContext(), sid)
		return account.Name, int(account.Kind), lookupErr
	}
	b, err := h.backend()
	if err != nil {
		return "", 0, errors.New("no domain object or AD client initialized")
	}
	name, kind, err := b.LookupSID(sid)
	if err != nil {
		return name, kind, fmt.Errorf("resolve account name from SID: %w", err)
	}
	return name, kind, nil
}

func (h *Handler) lookupName(name string) (string, int, error) {
	if h.queries != nil {
		account, lookupErr := h.queries.LookupName(h.readContext(), name)
		return account.SID, int(account.Kind), lookupErr
	}
	b, err := h.backend()
	if err != nil {
		return "", 0, errors.New("no domain object or AD client initialized")
	}
	sid, kind, err := b.LookupName(name)
	if err != nil {
		return sid, kind, fmt.Errorf("resolve SID from account name: %w", err)
	}
	return sid, kind, nil
}

func (h *Handler) sidToUID(sid string) (uint32, error) {
	if h.queries != nil {
		id, err := h.queries.SIDToUnixID(h.readContext(), sid, identityquery.User)
		if err != nil {
			return id.Value, fmt.Errorf("query UID from SID: %w", err)
		}
		return id.Value, nil
	}
	b, err := h.backend()
	if err != nil {
		return 0, errors.New("no domain object or AD client initialized")
	}
	uid, err := b.SIDToUID(sid)
	if err != nil {
		return 0, fmt.Errorf("resolve backend UID from SID: %w", err)
	}
	if uid == 0 {
		return 0, excludedUserNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return 0, fmt.Errorf("validate UID resolved from SID: %w", err)
	}
	return uid, nil
}

func (h *Handler) sidToGID(sid string) (uint32, error) {
	if h.queries != nil {
		id, err := h.queries.SIDToUnixID(h.readContext(), sid, identityquery.Group)
		if err != nil {
			return id.Value, fmt.Errorf("query GID from SID: %w", err)
		}
		return id.Value, nil
	}
	b, err := h.backend()
	if err != nil {
		return 0, errors.New("no domain object or AD client initialized")
	}
	gid, err := b.SIDToGID(sid)
	if err != nil {
		return 0, fmt.Errorf("resolve backend GID from SID: %w", err)
	}
	if gid == 0 {
		return 0, excludedGroupNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return 0, fmt.Errorf("validate GID resolved from SID: %w", err)
	}
	return gid, nil
}

func (h *Handler) uidToSID(uid uint32) (string, error) {
	if h.queries != nil && uid != 0 {
		sid, err := h.queries.UnixIDToSID(h.readContext(), identityquery.UnixID{Value: uid, Kind: identityquery.User})
		if err != nil {
			return sid, fmt.Errorf("query SID from UID: %w", err)
		}
		return sid, nil
	}
	if uid == 0 {
		return "", excludedUserNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return "", fmt.Errorf("validate UID for SID lookup: %w", err)
	}
	b, err := h.backend()
	if err != nil {
		return "", errors.New("no domain object or AD client initialized")
	}
	sid, err := b.UIDToSID(uid)
	if err != nil {
		return sid, fmt.Errorf("resolve backend SID from UID: %w", err)
	}
	return sid, nil
}

func (h *Handler) gidToSID(gid uint32) (string, error) {
	if h.queries != nil && gid != 0 {
		sid, err := h.queries.UnixIDToSID(h.readContext(), identityquery.UnixID{Value: gid, Kind: identityquery.Group})
		if err != nil {
			return sid, fmt.Errorf("query SID from GID: %w", err)
		}
		return sid, nil
	}
	if gid == 0 {
		return "", excludedGroupNotFoundError()
	}
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return "", fmt.Errorf("validate GID for SID lookup: %w", err)
	}
	b, err := h.backend()
	if err != nil {
		return "", errors.New("no domain object or AD client initialized")
	}
	sid, err := b.GIDToSID(gid)
	if err != nil {
		return sid, fmt.Errorf("resolve backend SID from GID: %w", err)
	}
	return sid, nil
}

// NewHandler is the legacy/replay constructor. Production uses NewDomainHandler.
