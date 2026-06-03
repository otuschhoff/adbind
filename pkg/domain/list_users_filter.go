package domain

import (
	"strconv"
	"strings"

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

	attrs := rec.Attributes
	uid, ok := parseLDAPInt64(firstNonEmpty(attrs["uidnumber"]))
	if !ok || uid <= 0 {
		return false
	}

	gid, ok := parseLDAPInt64(firstNonEmpty(attrs["gidnumber"]))
	if !ok || gid < 0 {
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

	gid, ok := parseLDAPInt64(firstNonEmpty(attrs["gidnumber"]))
	if !ok || gid < 0 {
		return false
	}

	groupTypeRaw := strings.TrimSpace(firstNonEmpty(attrs["grouptype"]))
	if groupTypeRaw != "" && !isSecurityEnabledGroupType(groupTypeRaw) {
		return false
	}

	return true
}

func parseLDAPInt64(raw string) (int64, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return 0, false
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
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
