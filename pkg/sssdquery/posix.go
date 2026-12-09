package sssdquery

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
)

func posix(ctx context.Context, service *identityquery.Service, query lookup) ([]byte, error) {
	switch query.command {
	case cmdGetPWName, cmdGetPWUID:
		return passwdResponse(ctx, service, query)
	case cmdGetGRName, cmdGetGRGID:
		return groupResponse(ctx, service, query)
	case cmdInitGR:
		return membershipResponse(ctx, service, query.name)
	default:
		return nil, queryError(identityquery.Unsupported, "unsupported SSSD POSIX query")
	}
}

func passwdResponse(ctx context.Context, service *identityquery.Service, query lookup) ([]byte, error) {
	var user *ldapattr.UserInfo
	var err error
	if query.command == cmdGetPWUID {
		user, err = service.UserByUID(ctx, query.id)
	} else {
		user, err = service.UserByName(ctx, query.name)
	}
	if err != nil {
		return nil, fmt.Errorf("resolve SSSD passwd record: %w", err)
	}
	var e encoder
	e.word(1)
	e.word(0)
	appendUser(&e, user)
	return e.body, e.err
}

func groupResponse(ctx context.Context, service *identityquery.Service, query lookup) ([]byte, error) {
	var group *ldapattr.GroupInfo
	var err error
	if query.command == cmdGetGRGID {
		group, err = service.NativeGroupByGID(ctx, query.id)
	} else {
		group, err = service.NativeGroupByName(ctx, query.name)
	}
	if err != nil {
		return nil, fmt.Errorf("resolve SSSD group record: %w", err)
	}
	var e encoder
	e.word(1)
	e.word(0)
	if err := appendGroup(ctx, service, &e, group); err != nil {
		return nil, err
	}
	return e.body, e.err
}

func membershipResponse(ctx context.Context, service *identityquery.Service, name string) ([]byte, error) {
	membership, err := service.NativeGroups(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("resolve SSSD supplementary groups: %w", err)
	}
	if len(membership.Supplementary)+1 > (maxBodySize-8)/4 {
		return nil, queryError(identityquery.TooLarge, "SSSD membership exceeds packet limit")
	}
	var e encoder
	e.count(len(membership.Supplementary) + 1)
	e.word(0)
	e.word(membership.Primary)
	for _, gid := range membership.Supplementary {
		e.word(gid)
	}
	return e.body, e.err
}

func appendUser(e *encoder, user *ldapattr.UserInfo) {
	e.word(user.UID)
	e.word(user.GID)
	e.text(qualified(user.Username, user.Domain))
	e.text("*")
	e.text(user.Gecos)
	e.text(user.HomeDirectory)
	e.text(user.Shell)
}

func appendGroup(ctx context.Context, service *identityquery.Service, e *encoder, group *ldapattr.GroupInfo) error {
	e.word(group.GID)
	if len(group.Members) > (maxBodySize-16)/2 {
		return queryError(identityquery.TooLarge, "SSSD group member count exceeds packet limit")
	}
	e.count(len(group.Members))
	e.text(qualified(group.Name, group.Domain))
	e.text("*")
	if e.err != nil {
		return e.err
	}
	for _, member := range group.Members {
		user, err := service.UserByName(ctx, member)
		if err != nil {
			return fmt.Errorf("resolve SSSD group member: %w", err)
		}
		e.text(qualified(user.Username, user.Domain))
		if e.err != nil {
			return e.err
		}
	}
	return nil
}
