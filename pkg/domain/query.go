package domain

import (
	"context"
	"errors"
	"strings"

	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

// GetUser looks up a user by sAMAccountName using the domain's query context.
func (d *Domain) GetUser(username string) (*ldapattr.UserInfo, error) {
	return d.GetUserContext(d.queryContext(), username)
}

// GetUserContext looks up a user by sAMAccountName under ctx, checking the
// cache before LDAP. It rejects blank usernames.
func (d *Domain) GetUserContext(ctx context.Context, username string) (*ldapattr.UserInfo, error) {
	if err := ldapContextError(ctx); err != nil {
		return nil, err
	}
	d = d.WithContext(ctx)
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("username is required")
	}

	if user, found, err := d.cachedUser(schema.AttrSAMAccountName, username); found || err != nil {
		return user, err
	}

	read, err := withLDAPFailoverTimedContext(ctx, d, "user lookup for "+username, username, func(ctx context.Context, client *ldapclient.ADClient) (*ldapattr.UserInfo, error) {
		return client.WithContext(ctx).GetUserByName(username)
	})
	if err != nil {
		return nil, err
	}
	user := normalizeUserInfoCase(read.value)
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.watchDN(user.DN)
	}
	return user, nil
}

// GetGroup looks up a group by sAMAccountName using the domain's query context.
func (d *Domain) GetGroup(name string) (*ldapattr.GroupInfo, error) {
	return d.GetGroupContext(d.queryContext(), name)
}

// GetGroupContext looks up a group by sAMAccountName under ctx, checking the
// cache before LDAP. It rejects blank group names.
func (d *Domain) GetGroupContext(ctx context.Context, name string) (*ldapattr.GroupInfo, error) {
	if err := ldapContextError(ctx); err != nil {
		return nil, err
	}
	d = d.WithContext(ctx)
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("group name is required")
	}

	if group, found, err := d.cachedGroup(schema.AttrSAMAccountName, name); found || err != nil {
		return group, err
	}

	read, err := withLDAPFailoverTimedContext(ctx, d, "group lookup for "+name, name, func(ctx context.Context, client *ldapclient.ADClient) (*ldapattr.GroupInfo, error) {
		return client.WithContext(ctx).GetGroupByName(name)
	})
	if err != nil {
		return nil, err
	}
	grp := normalizeGroupInfoCase(read.value)
	if grp != nil && grp.DN != "" {
		d.idx.set(idxGroupSAMPrefix, grp.Name, grp.DN)
		d.idx.setGroupSAMGID(grp.Name, grp.GID)
		d.idx.setGroupSummaryByGID(grp.GID, grp.Name, grp.Members, grp.DN)
		d.watchDN(grp.DN)
	}
	return grp, nil
}

func recordToUser(appLogger *logging.Logger, rec ldapcache.ObjectRecord, homeDirBasePath string) *ldapattr.UserInfo {
	entry := recordToEntry(rec)
	if entry == nil {
		return nil
	}
	user, err := ldapattr.EntryToUserInfoWithHomeDirBase(entry, homeDirBasePath)
	if err != nil {
		appLogger.Debugf("[DOMAIN] Cached user is not a valid POSIX identity: %v", err)
		return nil
	}
	return normalizeUserInfoCase(user)
}

func recordToGroup(appLogger *logging.Logger, rec ldapcache.ObjectRecord) *ldapattr.GroupInfo {
	entry := recordToEntry(rec)
	if entry == nil {
		return nil
	}
	group, err := ldapattr.EntryToGroupInfo(entry)
	if err != nil {
		appLogger.Debugf("[DOMAIN] Cached group is not a valid POSIX identity: %v", err)
		return nil
	}
	return normalizeGroupInfoCase(group)
}

func normalizeUserInfoCase(user *ldapattr.UserInfo) *ldapattr.UserInfo {
	if user == nil {
		return nil
	}
	user.Username = strings.ToLower(strings.TrimSpace(user.Username))
	return user
}

func normalizeGroupInfoCase(group *ldapattr.GroupInfo) *ldapattr.GroupInfo {
	if group == nil {
		return nil
	}
	group.Name = strings.ToLower(strings.TrimSpace(group.Name))
	return group
}

func recordToEntry(rec ldapcache.ObjectRecord) *ldap.Entry {
	if strings.TrimSpace(rec.DN) == "" {
		return nil
	}
	attrs := make([]*ldap.EntryAttribute, 0, len(rec.Attributes))
	for k, v := range rec.Attributes {
		if k == "" {
			continue
		}
		name := canonicalLDAPAttrName(k)
		attrs = append(attrs, &ldap.EntryAttribute{Name: name, Values: append([]string(nil), v...)})
	}
	return &ldap.Entry{DN: rec.DN, Attributes: attrs}
}

func canonicalLDAPAttrName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case attrKeySAMAccountName:
		return schema.AttrSAMAccountName
	case attrKeyUIDNumber:
		return attrUIDNumber
	case attrKeyGIDNumber:
		return attrGIDNumber
	case "displayname":
		return "displayName"
	case "homedirectory":
		return "homeDirectory"
	case "unixhomedirectory":
		return "unixHomeDirectory"
	case "loginshell":
		return "loginShell"
	case attrKeyObjectSID:
		return schema.AttrObjectSID
	case "memberuid":
		return "memberUid"
	case "mssfu30memberuid":
		return "msSFU30MemberUid"
	default:
		return name
	}
}
