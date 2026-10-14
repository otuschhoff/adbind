package domain

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
	"github.com/otuschhoff/adbind/pkg/dcrouter"
	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
	"github.com/otuschhoff/adbind/pkg/ldapclient"
	"github.com/otuschhoff/adbind/pkg/ldaputil"
)

func (d *Domain) AuthenticateUser(username, password string) error {
	return d.authenticateLDAPOnce(d.queryContext(), func(ctx context.Context, client *ldapclient.ADClient) error {
		return client.AuthenticateUserContext(ctx, username, password)
	})
}

func (d *Domain) authenticateLDAPOnce(ctx context.Context, fn func(context.Context, *ldapclient.ADClient) error) error {
	ctx, cancel := context.WithTimeout(ctx, ldaputil.OperationTimeout)
	defer cancel()
	select {
	case <-d.stopCh:
		return ErrStopped
	default:
	}
	if d.lifecycleCtx != nil {
		stop := context.AfterFunc(d.lifecycleCtx, cancel)
		defer stop()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	clients := d.orderedLDAPClients()
	if len(clients) == 0 {
		d.recoverLDAPContext(ctx)
		clients = d.orderedLDAPClients()
	}
	for _, candidate := range clients {
		release, borrowed := d.borrowLDAPClient(candidate)
		if !borrowed {
			continue
		}
		attempt, ok := d.router.BeginAttempt(candidate.fqdn, dcrouter.DCRoleLDAP)
		if !ok {
			release()
			continue
		}
		err := fn(ctx, candidate.client)
		release()
		feedback := err
		d.mu.RLock()
		current := d.dcClients[candidate.fqdn] == candidate.client
		d.mu.RUnlock()
		if ctx.Err() != nil || !current {
			feedback = context.Canceled
		}
		d.router.FinishAttempt(attempt, feedback)
		return err
	}
	return ldap.NewError(ldap.LDAPResultUnavailable, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain))
}

func (d *Domain) GetUserByUID(uid uint32) (*ldapattr.UserInfo, error) {
	user, _, err := d.GetUserByUIDTimed(uid)
	return user, err
}

func (d *Domain) GetGroupByGID(gid uint32) (*ldapattr.GroupInfo, error) {
	group, _, err := d.GetGroupByGIDTimed(gid)
	return group, err
}

func (d *Domain) GetUserGroups(username string) ([]uint32, error) {
	gids, _, err := d.GetUserGroupsTimed(username)
	return gids, err
}

func isSecurityEnabledGroupType(groupTypeRaw string) bool {
	return ldapattr.IsSecurityEnabledGroupType(groupTypeRaw)
}

func (d *Domain) GetUserBySID(sid string) (*ldapattr.UserInfo, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return nil, err
	}
	if user, found, err := d.cachedUser("objectSid", canonical); found || err != nil {
		return user, err
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return nil, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	user, err := client.GetUserBySID(canonical)
	if err != nil {
		return nil, err
	}
	if user != nil && user.DN != "" {
		d.idx.set(idxUserSAMPrefix, user.Username, user.DN)
		d.idx.setUserSID(user.SID, user.DN)
		d.watchDN(user.DN)
	}
	return user, nil
}

func (d *Domain) GetUserSIDsBySID(sid string) ([]string, error) {
	targetSID := strings.TrimSpace(sid)
	if targetSID == "" {
		return nil, fmt.Errorf("user SID is required")
	}

	sids, err := withLDAPFailover(d, "user SID expansion for "+targetSID, targetSID, func(client *ldapclient.ADClient) ([]string, error) {
		return client.GetUserSIDsBySID(targetSID)
	})
	if err != nil {
		return nil, err
	}
	return sids, nil
}

func (d *Domain) GetUserAliasSIDsBySID(sid string) ([]string, error) {
	targetSID := strings.TrimSpace(sid)
	if targetSID == "" {
		return nil, fmt.Errorf("user SID is required")
	}

	sids, err := withLDAPFailover(d, "user alias SID expansion for "+targetSID, targetSID, func(client *ldapclient.ADClient) ([]string, error) {
		return client.GetUserAliasSIDsBySID(targetSID)
	})
	if err != nil {
		return nil, err
	}
	return sids, nil
}

func (d *Domain) GetComputerSID(hostname string) (string, error) {
	if err := d.queryContext().Err(); err != nil {
		return "", err
	}
	host := strings.TrimSpace(hostname)
	hostUpper := strings.ToUpper(host)
	hostUpperNoDollar := strings.TrimSuffix(hostUpper, "$")

	if hostUpperNoDollar != "" {
		var cachedSID string
		if err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
			if cachedSID != "" {
				return nil
			}
			if !containsFold(rec.Attributes["objectclass"], "computer") {
				return nil
			}

			sam := strings.ToUpper(strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"])))
			dnsHost := strings.ToUpper(strings.TrimSpace(firstNonEmpty(rec.Attributes["dnshostname"])))
			if sam == "" && dnsHost == "" {
				return nil
			}

			samNoDollar := strings.TrimSuffix(sam, "$")
			if sam != hostUpperNoDollar+"$" && samNoDollar != hostUpperNoDollar && dnsHost != hostUpper {
				return nil
			}

			sid := strings.TrimSpace(recordSIDString(rec))
			if sid == "" {
				return nil
			}
			cachedSID = sid
			d.watchDN(rec.DN)
			return nil
		}); err != nil {
			return "", fmt.Errorf("cached computer SID: %w", err)
		}
		if cachedSID != "" {
			return cachedSID, nil
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GetComputerSID(hostname)
}

func (d *Domain) LookupSID(sid string) (name string, accountType int, err error) {
	if err := d.queryContext().Err(); err != nil {
		return "", 0, err
	}
	targetSID := strings.TrimSpace(sid)
	if targetSID != "" {
		if dn := d.idx.GetUserDNBySID(targetSID); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				recSID := recordSIDString(rec)
				if recSID != "" && strings.EqualFold(recSID, targetSID) {
					cachedName := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
					if cachedName != "" {
						d.idx.set(idxUserSAMPrefix, cachedName, rec.DN)
						if err := d.queryContext().Err(); err != nil {
							return "", 0, err
						}
						return cachedName, 1, nil
					}
				}
			}
		}

		if dn := d.idx.GetGroupDNBySID(targetSID); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				recSID := recordSIDString(rec)
				if recSID != "" && strings.EqualFold(recSID, targetSID) {
					cachedName := strings.TrimSpace(firstNonEmpty(rec.Attributes["samaccountname"]))
					if cachedName != "" {
						d.idx.set(idxGroupSAMPrefix, cachedName, rec.DN)
						if err := d.queryContext().Err(); err != nil {
							return "", 0, err
						}
						return cachedName, 2, nil
					}
				}
			}
		}

		cachedName := ""
		cachedType := 0
		if err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
			if cachedName != "" {
				return nil
			}
			recSID := recordSIDString(rec)
			if recSID == "" || !strings.EqualFold(recSID, targetSID) {
				return nil
			}

			attrs := rec.Attributes
			if attrs == nil {
				return nil
			}
			cachedName = strings.TrimSpace(firstNonEmpty(attrs["samaccountname"]))
			if cachedName == "" {
				return nil
			}

			isUser := containsFold(attrs["objectclass"], "user")
			isGroup := containsFold(attrs["objectclass"], "group")
			if isUser {
				cachedType = 1
				d.idx.set(idxUserSAMPrefix, cachedName, rec.DN)
				d.idx.setUserSID(recSID, rec.DN)
				d.watchDN(rec.DN)
			} else if isGroup {
				cachedType = 2
				d.idx.set(idxGroupSAMPrefix, cachedName, rec.DN)
				d.idx.setGroupSID(recSID, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		}); err != nil {
			return "", 0, fmt.Errorf("cached SID lookup: %w", err)
		}
		if cachedName != "" {
			return cachedName, cachedType, nil
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.LookupSID(sid)
}

func (d *Domain) LookupName(name string) (sid string, accountType int, err error) {
	if err := d.queryContext().Err(); err != nil {
		return "", 0, err
	}
	targetName := strings.TrimSpace(name)
	if targetName != "" {
		if dn := d.idx.GetUserDNBySAM(targetName); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				if sid := strings.TrimSpace(recordSIDString(rec)); sid != "" {
					if err := d.queryContext().Err(); err != nil {
						return "", 0, err
					}
					return sid, 1, nil
				}
			}
		}

		if dn := d.idx.GetGroupDNBySAM(targetName); dn != "" {
			d.watchDN(dn)
			rec, found, recErr := ldapcache.LoadObjectRecordByDN(dn)
			if recErr == nil && found {
				if sid := strings.TrimSpace(recordSIDString(rec)); sid != "" {
					if err := d.queryContext().Err(); err != nil {
						return "", 0, err
					}
					return sid, 2, nil
				}
			}
		}
	}

	if targetName != "" {
		cachedSID := ""
		cachedType := 0
		if err := d.iterateCachedObjects(func(rec ldapcache.ObjectRecord) error {
			if cachedSID != "" {
				return nil
			}
			attrs := rec.Attributes
			if attrs == nil {
				return nil
			}
			sam := strings.TrimSpace(firstNonEmpty(attrs["samaccountname"]))
			if sam == "" || !strings.EqualFold(sam, targetName) {
				return nil
			}

			recSID := recordSIDString(rec)
			if recSID == "" {
				return nil
			}
			cachedSID = recSID

			isUser := containsFold(attrs["objectclass"], "user")
			isGroup := containsFold(attrs["objectclass"], "group")
			if isUser {
				cachedType = 1
				d.idx.set(idxUserSAMPrefix, sam, rec.DN)
				d.watchDN(rec.DN)
			} else if isGroup {
				cachedType = 2
				d.idx.set(idxGroupSAMPrefix, sam, rec.DN)
				d.watchDN(rec.DN)
			}
			return nil
		}); err != nil {
			return "", 0, fmt.Errorf("cached name lookup: %w", err)
		}
		if cachedSID != "" {
			return cachedSID, cachedType, nil
		}
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.LookupName(name)
}

func recordSIDString(rec ldapcache.ObjectRecord) string {
	if rec.Attributes == nil {
		return ""
	}
	raw := strings.TrimSpace(firstNonEmpty(rec.Attributes["objectsid"]))
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToUpper(raw), "S-") {
		return raw
	}
	// Cached records are JSON-encoded. Binary objectSid bytes can be mangled when
	// persisted as strings, so only trust canonical textual SIDs from cache.
	return ""
}

func (d *Domain) SIDToUID(sid string) (uint32, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, err
	}
	entry, found, err := d.cachedMappedEntry("user", "objectSid", canonical)
	if err != nil {
		return 0, err
	}
	if found {
		return ldapattr.POSIXID(entry, "uidNumber")
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.SIDToUID(canonical)
}

func (d *Domain) SIDToGID(sid string) (uint32, error) {
	canonical, err := ldapattr.CanonicalSID(sid)
	if err != nil {
		return 0, err
	}
	entry, found, err := d.cachedMappedEntry("group", "objectSid", canonical)
	if err != nil {
		return 0, err
	}
	if found {
		return ldapattr.POSIXID(entry, "gidNumber")
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return 0, fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.SIDToGID(canonical)
}

func (d *Domain) UIDToSID(uid uint32) (string, error) {
	if err := ldapattr.ValidatePOSIXID(uid, "uidNumber"); err != nil {
		return "", err
	}
	entry, found, err := d.cachedMappedEntry("user", "uidNumber", strconv.FormatUint(uint64(uid), 10))
	if err != nil {
		return "", err
	}
	if found {
		return ldapattr.EntrySID(entry)
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.UIDToSID(uid)
}

func (d *Domain) GIDToSID(gid uint32) (string, error) {
	if err := ldapattr.ValidatePOSIXID(gid, "gidNumber"); err != nil {
		return "", err
	}
	entry, found, err := d.cachedMappedEntry("group", "gidNumber", strconv.FormatUint(uint64(gid), 10))
	if err != nil {
		return "", err
	}
	if found {
		return ldapattr.EntrySID(entry)
	}

	client, release := d.pickClient()
	defer release()
	if client == nil {
		return "", fmt.Errorf("no LDAP DC connection available for domain %s", d.dnsDomain)
	}
	return client.GIDToSID(gid)
}
