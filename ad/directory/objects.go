package directory

import (
	"context"
	"errors"
	"fmt"
	"strings"

	adldap "github.com/otuschhoff/adbind/ad/ldap"
	"github.com/otuschhoff/adbind/ad/schema"
	"github.com/otuschhoff/ldap/v3"
)

// UniqueFinder supplies complete unique reads within its configured/verified
// directory base. It is borrowed by Users and Groups and is never closed.
type UniqueFinder interface {
	FindUnique(context.Context, Selector, []string) (*adldap.Entry, error)
}

type (
	// Users looks up user metadata through a borrowed unique reader.
	Users struct{ finder UniqueFinder }
	// Groups looks up group metadata through a borrowed unique reader.
	Groups struct{ finder UniqueFinder }
)

// NewUsers borrows finder for user metadata lookups.
func NewUsers(finder UniqueFinder) *Users { return &Users{finder: finder} }

// NewGroups borrows finder for group metadata lookups.
func NewGroups(finder UniqueFinder) *Groups { return &Groups{finder: finder} }

// User is a caller-owned metadata snapshot, not a membership or POSIX
// identity models. Optional metadata may be empty. Mail selection is explicit
// and lazy so accounts without a mailbox remain valid directory objects.
type User struct {
	DN, SAMAccountName, UserPrincipalName, DisplayName string
	Entry                                              *adldap.Entry
}

// Group is a caller-owned metadata snapshot; it does not describe membership.
type Group struct {
	DN, SAMAccountName, DisplayName, Description string
	Entry                                        *adldap.Entry
}

// CanonicalMail applies the directory mailbox policy to the user snapshot.
func (user *User) CanonicalMail() (string, error) {
	if user == nil {
		return "", ErrMalformed
	}
	return CanonicalMail(user.Entry)
}

// CanonicalMail applies the directory mailbox policy to the group snapshot.
func (group *Group) CanonicalMail() (string, error) {
	if group == nil {
		return "", ErrMalformed
	}
	return CanonicalMail(group.Entry)
}

// FindBySAM returns a validated user snapshot without requiring a mailbox.
func (users *Users) FindBySAM(ctx context.Context, name string) (*User, error) {
	if ctx == nil || users == nil || users.finder == nil {
		return nil, errors.New("explicit context and unique directory reader required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original context error.
	}
	selector, err := UserBySAM(name)
	if err != nil {
		return nil, err
	}
	entry, err := users.finder.FindUnique(ctx, selector, []string{
		schema.AttrObjectClass, schema.AttrSAMAccountName, "userPrincipalName", "displayName", "mail", "proxyAddresses",
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the borrowed finder's error identity.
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

// FindBySAM returns a validated group snapshot without requiring a mailbox.
func (groups *Groups) FindBySAM(ctx context.Context, name string) (*Group, error) {
	if ctx == nil || groups == nil || groups.finder == nil {
		return nil, errors.New("explicit context and unique directory reader required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err //nolint:wrapcheck // Preserve the original context error.
	}
	selector, err := GroupBySAM(name)
	if err != nil {
		return nil, err
	}
	entry, err := groups.finder.FindUnique(ctx, selector, []string{
		schema.AttrObjectClass, schema.AttrSAMAccountName, "displayName", "description", "mail", "proxyAddresses",
	})
	if err != nil {
		return nil, err //nolint:wrapcheck // Preserve the borrowed finder's error identity.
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

func object(entry *adldap.Entry, requested, class string) (*adldap.Entry, string, error) {
	if entry == nil || entry.DN == "" {
		return nil, "", ErrMalformed
	}
	if _, err := ldap.ParseDN(entry.DN); err != nil {
		return nil, "", errors.Join(ErrMalformed, err)
	}
	account, err := SingleValue(entry, schema.AttrSAMAccountName)
	if err != nil {
		return nil, "", err
	}
	if !strings.EqualFold(account, requested) {
		return nil, "", fmt.Errorf("%w: account does not match selector", ErrMalformed)
	}
	classes, err := attributeValues(entry, schema.AttrObjectClass)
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

func optionalValue(entry *adldap.Entry, name string) (string, error) {
	value, err := SingleValue(entry, name)
	if errors.Is(err, ErrMissingAttribute) {
		return "", nil
	}
	return value, err
}

// Absent optional attributes are represented by an empty slice. Repeated
// attribute blocks are never combined into apparently valid data.
func attributeValues(entry *adldap.Entry, name string) ([]string, error) {
	attribute, err := findAttribute(entry, name)
	if err != nil || attribute == nil {
		return nil, err
	}
	values := make([]string, len(attribute.Values))
	for index, value := range attribute.Values {
		values[index] = string(value)
	}
	return values, nil
}

func findAttribute(entry *adldap.Entry, name string) (*adldap.Attribute, error) {
	if entry == nil {
		return nil, ErrMalformed
	}
	var found *adldap.Attribute
	for index := range entry.Attributes {
		attribute := &entry.Attributes[index]
		base, _, optioned := strings.Cut(attribute.Name, ";")
		if optioned && strings.EqualFold(base, name) {
			return nil, fmt.Errorf("%w: %s", ErrIncompleteAttribute, name)
		}
		if !strings.EqualFold(attribute.Name, name) {
			continue
		}
		if found != nil {
			return nil, ErrAmbiguousAttribute
		}
		found = attribute
	}
	return found, nil
}
