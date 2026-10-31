package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/ad/ldapclient"
)

// UniqueFinder supplies complete unique reads within its configured/verified
// directory base. It is borrowed by Users and Groups and is never closed.
type UniqueFinder interface {
	FindUnique(context.Context, Selector, []string) (*ldapclient.Entry, error)
}

type Users struct{ finder UniqueFinder }
type Groups struct{ finder UniqueFinder }

func NewUsers(finder UniqueFinder) *Users   { return &Users{finder: finder} }
func NewGroups(finder UniqueFinder) *Groups { return &Groups{finder: finder} }

// User and Group are caller-owned metadata snapshots, not membership or POSIX
// identity models. Optional metadata may be empty. Mail selection is explicit
// and lazy so accounts without a mailbox remain valid directory objects.
type User struct {
	DN, SAMAccountName, UserPrincipalName, DisplayName string
	Entry                                              *ldapclient.Entry
}

type Group struct {
	DN, SAMAccountName, DisplayName, Description string
	Entry                                        *ldapclient.Entry
}

func (user *User) CanonicalMail() (string, error) {
	if user == nil {
		return "", ErrMalformed
	}
	return CanonicalMail(user.Entry)
}

func (group *Group) CanonicalMail() (string, error) {
	if group == nil {
		return "", ErrMalformed
	}
	return CanonicalMail(group.Entry)
}

func (users *Users) FindBySAM(ctx context.Context, name string) (*User, error) {
	if ctx == nil || users == nil || users.finder == nil {
		return nil, fmt.Errorf("explicit context and unique directory reader required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	selector, err := UserBySAM(name)
	if err != nil {
		return nil, err
	}
	entry, err := users.finder.FindUnique(ctx, selector, []string{"objectClass", "sAMAccountName", "userPrincipalName", "displayName", "mail", "proxyAddresses"})
	if err != nil {
		return nil, err
	}
	entry, account, err := object(entry, name, "user")
	if err != nil {
		return nil, err
	}
	principal, err := optionalValue(entry, "userPrincipalName")
	if err != nil {
		return nil, err
	}
	display, err := optionalValue(entry, "displayName")
	if err != nil {
		return nil, err
	}
	return &User{DN: entry.DN, SAMAccountName: account, UserPrincipalName: principal, DisplayName: display, Entry: entry}, nil
}

func (groups *Groups) FindBySAM(ctx context.Context, name string) (*Group, error) {
	if ctx == nil || groups == nil || groups.finder == nil {
		return nil, fmt.Errorf("explicit context and unique directory reader required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	selector, err := GroupBySAM(name)
	if err != nil {
		return nil, err
	}
	entry, err := groups.finder.FindUnique(ctx, selector, []string{"objectClass", "sAMAccountName", "displayName", "description", "mail", "proxyAddresses"})
	if err != nil {
		return nil, err
	}
	entry, account, err := object(entry, name, "group")
	if err != nil {
		return nil, err
	}
	display, err := optionalValue(entry, "displayName")
	if err != nil {
		return nil, err
	}
	description, err := optionalValue(entry, "description")
	if err != nil {
		return nil, err
	}
	return &Group{DN: entry.DN, SAMAccountName: account, DisplayName: display, Description: description, Entry: entry}, nil
}

func object(entry *ldapclient.Entry, requested, class string) (*ldapclient.Entry, string, error) {
	if entry == nil || entry.DN == "" {
		return nil, "", ErrMalformed
	}
	if _, err := ldap.ParseDN(entry.DN); err != nil {
		return nil, "", errors.Join(ErrMalformed, err)
	}
	account, err := SingleValue(entry, "sAMAccountName")
	if err != nil {
		return nil, "", err
	}
	if !strings.EqualFold(account, requested) {
		return nil, "", fmt.Errorf("%w: account does not match selector", ErrMalformed)
	}
	classes, err := attributeValues(entry, "objectClass")
	if err != nil {
		return nil, "", err
	}
	if len(classes) == 0 {
		return nil, "", ErrMissingAttribute
	}
	matched, person, computer := false, false, false
	for _, value := range classes {
		matched = matched || strings.EqualFold(value, class)
		person = person || strings.EqualFold(value, "person")
		computer = computer || strings.EqualFold(value, "computer")
	}
	if !matched || class == "user" && (!person || computer) {
		return nil, "", fmt.Errorf("%w: unexpected object class", ErrMalformed)
	}
	return ownedEntry(*entry), account, nil
}

func optionalValue(entry *ldapclient.Entry, name string) (string, error) {
	value, err := SingleValue(entry, name)
	if errors.Is(err, ErrMissingAttribute) {
		return "", nil
	}
	return value, err
}

// Absent optional attributes are represented by an empty slice. Repeated
// attribute blocks are never combined into apparently valid data.
func attributeValues(entry *ldapclient.Entry, name string) ([]string, error) {
	if entry == nil {
		return nil, ErrMalformed
	}
	var values []string
	found := false
	for _, attribute := range entry.Attributes {
		base, _, optioned := strings.Cut(attribute.Name, ";")
		if optioned && strings.EqualFold(base, name) {
			return nil, fmt.Errorf("%w: %s", ErrIncompleteAttribute, name)
		}
		if !strings.EqualFold(attribute.Name, name) {
			continue
		}
		if found {
			return nil, ErrAmbiguousAttribute
		}
		found = true
		values = make([]string, len(attribute.Values))
		for index, value := range attribute.Values {
			values[index] = string(value)
		}
	}
	return values, nil
}
