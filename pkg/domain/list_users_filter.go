package domain

import (
	"strings"

	"github.com/otuschhoff/adbind/pkg/ldapattr"
	"github.com/otuschhoff/adbind/pkg/ldapcache"
)

func isEligibleListUserRecord(rec ldapcache.ObjectRecord) bool {
	attrs := rec.Attributes
	if len(attrs) == 0 {
		return false
	}

	objClasses := attrs["objectclass"]
	if !containsFold(objClasses, "user") {
		return false
	}
	if containsFold(objClasses, "computer") {
		return false
	}

	if categories := attrs["objectcategory"]; len(categories) > 0 && !attrContainsFold(categories, "person") {
		return false
	}

	if strings.TrimSpace(firstNonEmpty(attrs["samaccountname"])) == "" {
		return false
	}

	return true
}

func isEligibleListUserWithPOSIXRecord(rec ldapcache.ObjectRecord) bool {
	if !isEligibleListUserRecord(rec) {
		return false
	}

	entry := recordToEntry(rec)
	if _, err := ldapattr.POSIXID(entry, "uidNumber"); err != nil {
		return false
	}
	if _, err := ldapattr.POSIXID(entry, "gidNumber"); err != nil {
		return false
	}

	return true
}

func isEligibleListGroupRecord(rec ldapcache.ObjectRecord) bool {
	attrs := rec.Attributes
	if len(attrs) == 0 {
		return false
	}

	if !containsFold(attrs["objectclass"], "group") {
		return false
	}

	if strings.TrimSpace(firstNonEmpty(attrs["samaccountname"])) == "" {
		return false
	}

	if _, err := ldapattr.POSIXID(recordToEntry(rec), "gidNumber"); err != nil {
		return false
	}

	groupTypeRaw := strings.TrimSpace(firstNonEmpty(attrs["grouptype"]))
	if groupTypeRaw != "" && !isSecurityEnabledGroupType(groupTypeRaw) {
		return false
	}

	return true
}

func attrContainsFold(values []string, token string) bool {
	token = strings.ToLower(strings.TrimSpace(token))
	if token == "" {
		return false
	}
	for _, v := range values {
		if strings.Contains(strings.ToLower(v), token) {
			return true
		}
	}
	return false
}
