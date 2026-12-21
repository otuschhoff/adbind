// Package queryaccess owns local caller authorization, not directory authority
// or protocol/provider enablement.
package queryaccess

import (
	"errors"
	"fmt"
	"io/fs"
	"slices"
)

// Family identifies a query surface with its own caller access rules.
type Family string

// Query surfaces and the limits on configured caller UIDs.
const (
	Winbind  Family = "winbind"
	NSS      Family = "sssd-nss"
	NSLCD    Family = "nslcd"
	UserDB   Family = "userdb"
	Autofs   Family = "sssd-autofs"
	SSH      Family = "ssh"
	Sudo     Family = "sudo"
	InfoPipe Family = "infopipe"

	MaxAllowedUIDs        = 64
	MaxUID         uint32 = 1<<32 - 2 // Linux reserves (uid_t)-1 as an invalid UID.
)

// Policy is immutable after construction. Its zero value denies every caller,
// including root. It must only be checked against transport-verified identities.
type Policy struct {
	family Family
	uids   []uint32
}

// NewPolicy validates and copies the UID allowlist for a sensitive family.
// Public families require an empty allowlist.
func NewPolicy(family Family, allowedUIDs []uint32) (Policy, error) {
	switch family {
	case Winbind, NSS, NSLCD, UserDB, Autofs:
		if len(allowedUIDs) != 0 {
			return Policy{}, fmt.Errorf("%s is public; sensitive-family allowlists cannot restrict or authorize it", family)
		}
	case SSH, Sudo, InfoPipe:
	default:
		return Policy{}, fmt.Errorf("unknown query access family %q", family)
	}
	if len(allowedUIDs) > MaxAllowedUIDs {
		return Policy{}, fmt.Errorf("%s allows at most %d caller UIDs", family, MaxAllowedUIDs)
	}
	uids := slices.Clone(allowedUIDs)
	slices.Sort(uids)
	for index, uid := range uids {
		if uid > MaxUID {
			return Policy{}, fmt.Errorf("%s caller UID must not be the invalid UID sentinel", family)
		}
		if index > 0 && uids[index-1] == uid {
			return Policy{}, fmt.Errorf("%s contains duplicate caller UIDs", family)
		}
	}
	return Policy{family: family, uids: uids}, nil
}

// Family returns the query surface this policy was constructed for.
func (p Policy) Family() Family { return p.family }

// AuthorizeUID checks a transport-verified UID and returns an error matching
// fs.ErrPermission when the policy denies access.
func (p Policy) AuthorizeUID(uid uint32) error {
	if uid <= MaxUID {
		switch p.family {
		case Winbind, NSS, NSLCD, UserDB, Autofs:
			return nil
		case SSH, Sudo, InfoPipe:
			if _, ok := slices.BinarySearch(p.uids, uid); ok {
				return nil
			}
		}
	}
	return fmt.Errorf("query caller access denied for family %q: %w", p.family, fs.ErrPermission)
}

// ForEndpoint binds a policy to the responder kind, preventing one family's
// allowlist from being used by another. InfoPipe instead verifies D-Bus senders.
func (p Policy) ForEndpoint(kind string) (Policy, error) {
	var family Family
	switch kind {
	case string(Winbind):
		family = Winbind
	case string(NSS):
		family = NSS
	case string(NSLCD):
		family = NSLCD
	case string(UserDB):
		family = UserDB
	case string(Autofs):
		family = Autofs
	case "sssd-ssh":
		family = SSH
	case "sssd-sudo":
		family = Sudo
	default:
		return Policy{}, errors.New("query endpoint has no defined caller access boundary")
	}
	if p.family == "" {
		return NewPolicy(family, nil)
	}
	if p.family != family {
		return Policy{}, errors.New("query endpoint kind and caller access family differ")
	}
	return p, nil
}
