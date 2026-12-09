package sssdquery

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func nameKind(command string) identityquery.Kind {
	switch command {
	case cmdGetSIDByUsername, cmdGetOrigByUsername:
		return identityquery.User
	case cmdGetSIDByGroupname, cmdGetOrigByGroupname:
		return identityquery.Group
	default:
		return 0
	}
}

func idmap(ctx context.Context, service *identityquery.Service, query lookup) ([]byte, error) {
	var account identityquery.Account
	var err error
	var id identityquery.UnixID
	var original identityquery.OriginalIdentity
	switch query.command {
	case cmdGetSIDByName, cmdGetSIDByUsername, cmdGetSIDByGroupname:
		if kind := nameKind(query.command); kind != 0 {
			account, err = service.LookupNameKind(ctx, query.name, kind)
		} else {
			account, err = service.LookupName(ctx, query.name)
		}
	case cmdGetSIDByID, cmdGetSIDByUID, cmdGetSIDByGID:
		var lookupErr error
		account, lookupErr = lookupNumericAccount(ctx, service, query)
		if lookupErr != nil {
			return nil, lookupErr
		}
	case cmdGetNameBySID, cmdGetIDBySID:
		account, err = service.LookupSID(ctx, query.name)
		if err == nil && query.command == cmdGetIDBySID {
			id, err = service.SIDToUnixID(ctx, account.SID, account.Kind)
		}
	case cmdGetOrigByName, cmdGetOrigByUsername, cmdGetOrigByGroupname:
		original, err = service.OriginalIdentity(ctx, query.name, nameKind(query.command))
		account = original.Account
	default:
		return nil, queryError(identityquery.Unsupported, "unsupported SSSD idmap query")
	}
	if err != nil {
		return nil, fmt.Errorf("resolve SSSD ID mapping: %w", err)
	}
	return encodeIDMapResponse(query, account, id, original)
}

func encodeIDMapResponse(query lookup, account identityquery.Account, id identityquery.UnixID, original identityquery.OriginalIdentity) ([]byte, error) {
	var e encoder
	e.word(1)
	e.word(0)
	// These values are the frozen sss_id_type UID/GID tags. BOTH is never
	// inferred from equal numeric IDs or from one arbitrary lookup winner.
	switch account.Kind {
	case identityquery.User:
		e.word(1)
	case identityquery.Group:
		e.word(2)
	default:
		return nil, queryError(identityquery.Unsupported, "SSSD identity class is not representable")
	}
	switch query.command {
	case cmdGetNameBySID:
		e.text(qualified(account.Name, account.Domain))
	case cmdGetIDBySID:
		e.word(id.Value)
	case cmdGetOrigByName, cmdGetOrigByUsername, cmdGetOrigByGroupname:
		e.text("originalDN")
		e.text(original.DN)
		e.text("objectSIDString")
		e.text(account.SID)
	default:
		e.text(account.SID)
	}
	return e.body, e.err
}

func lookupNumericAccount(ctx context.Context, service *identityquery.Service, query lookup) (identityquery.Account, error) {
	kind := identityquery.User
	if query.command == cmdGetSIDByGID {
		kind = identityquery.Group
	}
	sid, err := service.UnixIDToSID(ctx, identityquery.UnixID{Value: query.id, Kind: kind})
	if query.command == cmdGetSIDByID {
		groupSID, groupErr := service.UnixIDToSID(ctx, identityquery.UnixID{Value: query.id, Kind: identityquery.Group})
		switch {
		case err == nil && groupErr == nil:
			return identityquery.Account{}, queryError(identityquery.Ambiguous, "UID/GID collision is not a proven SSSD BOTH mapping")
		case groupErr != nil && identityquery.CodeOf(groupErr) != identityquery.NotFound:
			return identityquery.Account{}, fmt.Errorf("check SSSD ID mapping for group collision: %w", groupErr)
		case identityquery.CodeOf(err) == identityquery.NotFound && groupErr == nil:
			sid, err = groupSID, nil
		}
	}
	if err != nil {
		return identityquery.Account{}, fmt.Errorf("resolve SSSD ID mapping: %w", err)
	}
	account, err := service.LookupSID(ctx, sid)
	if err != nil {
		return identityquery.Account{}, fmt.Errorf("resolve SSSD ID mapping: %w", err)
	}
	return account, nil
}
