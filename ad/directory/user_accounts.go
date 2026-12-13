package directory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
)

// UserAccount holds core Active Directory account state attributes for a
// matched user (used for enable/disable, unlock, expiry, and password reset).
type UserAccount struct {
	Account        string
	Name           string
	DisplayName    string
	UPN            string
	DN             string
	GUID           string
	UAC            uint32
	AccountExpires string
	LockoutTime    string
}

// FindUserAccounts searches under baseDN for user objects matching term and
// returns decoded [UserAccount] records sorted by sAMAccountName then DN.
// Returns (nil, nil) when no users match.
func FindUserAccounts(
	ctx context.Context,
	q Querier,
	baseDN, term string,
) ([]UserAccount, error) {
	rows, err := MatchPrincipals(ctx, q, baseDN, term, MatchOptions{
		Kinds: []PrincipalKind{PrincipalUser},
		Attributes: []string{
			schema.AttrObjectGUID,
			schema.AttrSAMAccountName,
			attrCN,
			attrDisplayName,
			"userPrincipalName",
			schema.AttrUserAccountControl,
			attrAccountExpires,
			attrLockoutTime,
		},
	})
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	out := make([]UserAccount, 0, len(rows))
	for _, row := range rows {
		dn, dnErr := adldap.ParseDN(row.DN)
		guid, ok := row.GUID()
		uac, uacErr := strconv.ParseUint(row.Text(schema.AttrUserAccountControl), decimalBase, uint32BitSize)
		if dnErr != nil || !ok || uacErr != nil {
			return nil, fmt.Errorf("decode user account %q: %w", row.DN, ErrMalformed)
		}
		out = append(out, UserAccount{
			Account:        row.Text(schema.AttrSAMAccountName),
			Name:           row.Text(attrCN),
			DisplayName:    row.Text(attrDisplayName),
			UPN:            row.Text("userPrincipalName"),
			DN:             dn.String(),
			GUID:           guid.String(),
			UAC:            uint32(uac),
			AccountExpires: row.Text(attrAccountExpires),
			LockoutTime:    row.Text(attrLockoutTime),
		})
	}
	slices.SortFunc(out, func(a, b UserAccount) int {
		return cmp.Or(compareFold(a.Account, b.Account), compareFold(a.DN, b.DN))
	})
	return out, nil
}
