package nslcdquery

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/protocol"
)

func qualified(name, domain string) string { return name + "@" + domain }

func appendUser(e *encoder, user *ldapattr.UserInfo) {
	if user == nil {
		e.err = queryError(identityquery.Unavailable, "nslcd user record is nil")
		return
	}
	e.word(protocol.NSLCDResultBegin)
	e.text(qualified(user.Username, user.Domain))
	e.text("*")
	e.word(user.UID)
	e.word(user.GID)
	e.text(user.Gecos)
	e.text(user.HomeDirectory)
	e.text(user.Shell)
}

func appendGroup(ctx context.Context, service *identityquery.Service, e *encoder, group *ldapattr.GroupInfo) error {
	if group == nil {
		return queryError(identityquery.Unavailable, "nslcd group record is nil")
	}
	e.word(protocol.NSLCDResultBegin)
	e.text(qualified(group.Name, group.Domain))
	e.text("*")
	e.word(group.GID)
	if len(group.Members) > maxBodySize/nslcdWordBytes {
		return queryError(identityquery.TooLarge, "nslcd group member count exceeds stream budget")
	}
	e.count(len(group.Members))
	for _, member := range group.Members {
		if e.err != nil {
			return e.err
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("nslcd group member lookup canceled: %w", err)
		}
		user, err := service.UserByName(ctx, member)
		if err != nil {
			return fmt.Errorf("resolve nslcd group member: %w", err)
		}
		if user == nil {
			return queryError(identityquery.Unavailable, "nslcd group member record is nil")
		}
		e.text(qualified(user.Username, user.Domain))
	}
	return e.err
}

func posix(ctx context.Context, service *identityquery.Service, command string, request *protocol.NSLCDRequest) ([]byte, error) {
	var e encoder
	switch command {
	case "PASSWD_BYNAME", "PASSWD_BYUID":
		var user *ldapattr.UserInfo
		var err error
		if command == "PASSWD_BYNAME" {
			user, err = service.UserByName(ctx, request.Name)
		} else {
			user, err = service.UserByUID(ctx, request.ID)
		}
		if err != nil {
			return nil, fmt.Errorf("look up nslcd passwd entry: %w", err)
		}
		appendUser(&e, user)
	case "GROUP_BYNAME", "GROUP_BYGID":
		var group *ldapattr.GroupInfo
		var err error
		if command == "GROUP_BYNAME" {
			group, err = service.NativeGroupByName(ctx, request.Name)
		} else {
			group, err = service.NativeGroupByGID(ctx, request.ID)
		}
		if err != nil {
			return nil, fmt.Errorf("look up nslcd group entry: %w", err)
		}
		if err := appendGroup(ctx, service, &e, group); err != nil {
			return nil, err
		}
	case "GROUP_BYMEMBER":
		err := appendMembership(ctx, service, &e, request.Name)
		if err != nil {
			return nil, err
		}
	}
	return e.body, e.err
}

func appendMembership(ctx context.Context, service *identityquery.Service, e *encoder, name string) error {
	membership, err := service.NativeGroups(ctx, name)
	if err != nil {
		return fmt.Errorf("look up groups for nslcd membership: %w", err)
	}
	if len(membership.Supplementary) >= identityquery.EnumerationMaxRecords {
		return queryError(identityquery.TooLarge, "nslcd supplementary group count exceeds budget")
	}
	// Only the client knows its caller-supplied primary/skipgroup. Emit the
	// primary group first, followed by supplementary groups, without allocating
	// a combined GID slice.
	if err := appendMembershipGID(ctx, service, e, membership.Primary); err != nil {
		return err
	}
	for _, gid := range membership.Supplementary {
		if err := appendMembershipGID(ctx, service, e, gid); err != nil {
			return err
		}
	}
	return nil
}

func appendMembershipGID(ctx context.Context, service *identityquery.Service, e *encoder, gid uint32) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("nslcd membership lookup canceled: %w", err)
	}
	sid, err := service.UnixIDToSID(ctx, identityquery.UnixID{Kind: identityquery.Group, Value: gid})
	if err != nil {
		return fmt.Errorf("resolve membership GID to SID: %w", err)
	}
	account, err := service.LookupSID(ctx, sid)
	if err != nil {
		return fmt.Errorf("look up membership account by SID: %w", err)
	}
	group := ldapattr.GroupInfo{Name: account.Name, Domain: account.Domain, GID: gid}
	return appendGroup(ctx, service, e, &group)
}

func (r *Responder) enumerate(ctx context.Context, service *identityquery.Service, command string) ([]byte, error) {
	var lease *identityquery.Enumeration
	var err error
	switch command {
	case "PASSWD_ALL":
		lease, err = service.Enumerate(ctx, identityquery.EnumerationEncoder{
			User: func(_ context.Context, user *ldapattr.UserInfo) (identityquery.EnumerationRecord, error) {
				var e encoder
				appendUser(&e, user)
				return identityquery.EnumerationRecord{Data: e.body}, e.err
			},
		})
	case "GROUP_ALL":
		lease, err = service.Enumerate(ctx, identityquery.EnumerationEncoder{
			Group: func(ctx context.Context, group *ldapattr.GroupInfo) (identityquery.EnumerationRecord, error) {
				var e encoder
				appendErr := appendGroup(ctx, service, &e, group)
				return identityquery.EnumerationRecord{Data: e.body}, appendErr
			},
		})
	default:
		lease, err = service.EnumerateDatabase(ctx, databaseKind(command), identityquery.DatabaseEncoder{
			Service: appendService, Host: appendHost, Network: appendNetwork,
		})
	}
	if err != nil {
		return nil, fmt.Errorf("open nslcd enumeration: %w", err)
	}
	defer lease.Close()
	records, err := lease.Page(ctx, service, identityquery.EnumerationMaxRecords, maxBodySize)
	if identityquery.CodeOf(err) == identityquery.EnumerationEnd {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read nslcd enumeration page: %w", err)
	}
	total := 0
	for _, record := range records {
		total += len(record.Data)
	}
	e := encoder{body: make([]byte, 0, min(total, maxBodySize))}
	for _, record := range records {
		e.append(record.Data)
	}
	return e.body, e.err
}
