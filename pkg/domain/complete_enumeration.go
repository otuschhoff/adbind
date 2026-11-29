package domain

import (
	"fmt"

	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// CompletePOSIXUsers enumerates POSIX users from LDAP within record and byte
// limits. It bypasses resident indexes, whose freshness does not rule out eviction.
func (d *Domain) CompletePOSIXUsers() ([]*ldapattr.UserInfo, error) {
	read, err := withLDAPFailoverTimed(d, "complete POSIX user inventory", "", func(client *ldapclient.ADClient) ([]*ldapattr.UserInfo, error) {
		users, err := client.CompletePOSIXUsers(identityquery.EnumerationMaxRecords, identityquery.EnumerationMaxBytes)
		if err != nil {
			return nil, fmt.Errorf("complete POSIX user enumeration: %w", err)
		}
		for i, user := range users {
			users[i] = normalizeUserInfoCase(user)
		}
		return users, nil
	})
	return read.value, err
}

// CompletePOSIXGroups enumerates POSIX groups from LDAP within record and byte
// limits, bypassing resident indexes that may have evicted entries.
func (d *Domain) CompletePOSIXGroups() ([]*ldapattr.GroupInfo, error) {
	read, err := withLDAPFailoverTimed(d, "complete POSIX group inventory", "", func(client *ldapclient.ADClient) ([]*ldapattr.GroupInfo, error) {
		groups, err := client.CompletePOSIXGroups(identityquery.EnumerationMaxRecords, identityquery.EnumerationMaxBytes)
		if err != nil {
			return nil, fmt.Errorf("complete POSIX group enumeration: %w", err)
		}
		for i, group := range groups {
			groups[i] = normalizeGroupInfoCase(group)
		}
		return groups, nil
	})
	return read.value, err
}
