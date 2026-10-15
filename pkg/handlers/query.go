package handlers

import (
	"context"
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/domain"
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

type queryDurationsKey struct{}

func userNameRecords(names []string) []*ldapattr.UserInfo {
	var users []*ldapattr.UserInfo
	for _, name := range names {
		users = append(users, &ldapattr.UserInfo{Username: name})
	}
	return users
}

func groupNameRecords(names []string) []*ldapattr.GroupInfo {
	var groups []*ldapattr.GroupInfo
	for _, name := range names {
		groups = append(groups, &ldapattr.GroupInfo{Name: name})
	}
	return groups
}

type queryBackend struct {
	domainBackend
	durations *domain.CallDurations
}

func (b queryBackend) record(durations domain.CallDurations) {
	if b.durations != nil {
		b.durations.Cache += durations.Cache
		b.durations.LDAP += durations.LDAP
	}
}

func (b queryBackend) GetUserByName(name string) (*ldapattr.UserInfo, error) {
	user, durations, err := b.domainObj.GetUserTimed(name)
	b.record(durations)
	return user, err
}

func (b queryBackend) GetUserByUID(id uint32) (*ldapattr.UserInfo, error) {
	user, durations, err := b.domainObj.GetUserByUIDTimed(id)
	b.record(durations)
	return user, err
}

func (b queryBackend) GetGroupByName(name string) (*ldapattr.GroupInfo, error) {
	group, durations, err := b.domainObj.GetGroupTimed(name)
	b.record(durations)
	return group, err
}

func (b queryBackend) GetGroupByGID(id uint32) (*ldapattr.GroupInfo, error) {
	group, durations, err := b.domainObj.GetGroupByGIDTimed(id)
	b.record(durations)
	return group, err
}

func (b queryBackend) GetUserGroups(name string) ([]uint32, error) {
	gids, durations, err := b.domainObj.GetUserGroupsTimed(name)
	b.record(durations)
	return gids, err
}

func (b queryBackend) ResolveMemberName(dn string) (string, error) {
	return b.domainObj.ResolveMemberName(dn)
}

func (b queryBackend) ListUsers() ([]*ldapattr.UserInfo, error) {
	users, durations, err := b.domainObj.ListUsersTimed()
	b.record(durations)
	return users, err
}

func (b queryBackend) ListGroups() ([]*ldapattr.GroupInfo, error) {
	groups, durations, err := b.domainObj.ListGroupsTimed()
	b.record(durations)
	return groups, err
}

func (b queryBackend) ListPOSIXUsers() ([]*ldapattr.UserInfo, error) {
	return b.domainObj.ListPOSIXUsers()
}

func (b queryBackend) ListPOSIXGroups() ([]*ldapattr.GroupInfo, error) {
	return b.domainObj.ListPOSIXGroups()
}

func (h *Handler) initializeQueryBoundary() error {
	h.queries = nil
	if h.domainObj == nil {
		h.queries = nil
		return nil
	}
	owner := h.domainObj
	if h.dnsDomain != "" && !strings.EqualFold(strings.TrimSuffix(h.dnsDomain, "."), owner.DNSDomain()) {
		return fmt.Errorf("handler query scope does not match its Domain owner")
	}
	var aliases []string
	if h.domain != "" && (h.config == nil || !h.config.Domain.NameAuto) {
		aliases = append(aliases, h.domain)
	}
	if h.config != nil && h.config.Domain.NetbiosName != "" {
		aliases = append(aliases, h.config.Domain.NetbiosName)
	}
	queries, err := identityquery.New([]identityquery.Scope{{
		DNSName: owner.DNSDomain(), Aliases: aliases,
		Open: func(ctx context.Context) (identityquery.Backend, func() error) {
			view := owner.WithContext(ctx)
			durations, _ := ctx.Value(queryDurationsKey{}).(*domain.CallDurations)
			return queryBackend{domainBackend{view}, durations}, view.QueryFence()
		},
	}})
	if err != nil {
		return err
	}
	h.queries = queries
	return nil
}

func (h *Handler) readContext() context.Context {
	if h.requestCtx != nil {
		return h.requestCtx
	}
	return context.Background()
}

func (h *Handler) timedQueryContext() (context.Context, *domain.CallDurations) {
	durations := new(domain.CallDurations)
	return context.WithValue(h.readContext(), queryDurationsKey{}, durations), durations
}
