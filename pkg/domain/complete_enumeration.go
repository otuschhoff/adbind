package domain

import (
	"github.com/otuschhoff/adbind/pkg/identityquery"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
)

// Complete inventories deliberately bypass resident-object/name indexes: their
// TTL and refresh timestamps cannot certify that no object was evicted.
func (d *Domain) CompletePOSIXUsers() ([]*ldapattr.UserInfo, error) {
	return withLDAPFailover(d, "complete POSIX user inventory", "", func(client *ldapclient.ADClient) ([]*ldapattr.UserInfo, error) {
		users, err := client.CompletePOSIXUsers(identityquery.EnumerationMaxRecords, identityquery.EnumerationMaxBytes)
		if err != nil {
			return nil, err
		}
		for i, user := range users {
			users[i] = normalizeUserInfoCase(user)
		}
		return users, nil
	})
}

func (d *Domain) CompletePOSIXGroups() ([]*ldapattr.GroupInfo, error) {
	return withLDAPFailover(d, "complete POSIX group inventory", "", func(client *ldapclient.ADClient) ([]*ldapattr.GroupInfo, error) {
		groups, err := client.CompletePOSIXGroups(identityquery.EnumerationMaxRecords, identityquery.EnumerationMaxBytes)
		if err != nil {
			return nil, err
		}
		for i, group := range groups {
			groups[i] = normalizeGroupInfoCase(group)
		}
		return groups, nil
	})
}
