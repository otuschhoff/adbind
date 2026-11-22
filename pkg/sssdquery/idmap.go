package sssdquery

import (
	"context"
	"fmt"

	"github.com/otuschhoff/adbind/pkg/identityquery"
)

func nameKind(command string) identityquery.Kind {
	switch command {
	case "GETSIDBYUSERNAME", "GETORIGBYUSERNAME":
		return identityquery.User
	case "GETSIDBYGROUPNAME", "GETORIGBYGROUPNAME":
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
	case "GETSIDBYNAME", "GETSIDBYUSERNAME", "GETSIDBYGROUPNAME":
		if kind := nameKind(query.command); kind != 0 {
			account, err = service.LookupNameKind(ctx, query.name, kind)
		} else {
			account, err = service.LookupName(ctx, query.name)
		}
	case "GETSIDBYID", "GETSIDBYUID", "GETSIDBYGID":
		kind := identityquery.User
		if query.command == "GETSIDBYGID" {
			kind = identityquery.Group
		}
		var sid string
		sid, err = service.UnixIDToSID(ctx, identityquery.UnixID{Value: query.id, Kind: kind})
		if query.command == "GETSIDBYID" {
			groupSID, groupErr := service.UnixIDToSID(ctx, identityquery.UnixID{Value: query.id, Kind: identityquery.Group})
			switch {
			case err == nil && groupErr == nil:
				return nil, queryError(identityquery.Ambiguous, "UID/GID collision is not a proven SSSD BOTH mapping")
			case groupErr != nil && identityquery.CodeOf(groupErr) != identityquery.NotFound:
				return nil, fmt.Errorf("check SSSD ID mapping for group collision: %w", groupErr)
			case identityquery.CodeOf(err) == identityquery.NotFound && groupErr == nil:
				sid, err = groupSID, nil
			}
		}
		if err == nil {
			account, err = service.LookupSID(ctx, sid)
		}
	case "GETNAMEBYSID", "GETIDBYSID":
		account, err = service.LookupSID(ctx, query.name)
		if err == nil && query.command == "GETIDBYSID" {
			id, err = service.SIDToUnixID(ctx, account.SID, account.Kind)
		}
	case "GETORIGBYNAME", "GETORIGBYUSERNAME", "GETORIGBYGROUPNAME":
		original, err = service.OriginalIdentity(ctx, query.name, nameKind(query.command))
		account = original.Account
	default:
		return nil, queryError(identityquery.Unsupported, "unsupported SSSD idmap query")
	}
	if err != nil {
		return nil, fmt.Errorf("resolve SSSD ID mapping: %w", err)
	}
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
	case "GETNAMEBYSID":
		e.text(qualified(account.Name, account.Domain))
	case "GETIDBYSID":
		e.word(id.Value)
	case "GETORIGBYNAME", "GETORIGBYUSERNAME", "GETORIGBYGROUPNAME":
		e.text("originalDN")
		e.text(original.DN)
		e.text("objectSIDString")
		e.text(account.SID)
	default:
		e.text(account.SID)
	}
	return e.body, e.err
}
