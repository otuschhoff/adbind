package ldapclient

import (
	"fmt"
	"strings"

	"github.com/otuschhoff/adbind/pkg/logging"
	"github.com/otuschhoff/ldap/v3"
)

func logLDAPSearchRequest(appLogger *logging.Logger, debug bool, serverHost string, req *ldap.SearchRequest) {
	if !debug || req == nil {
		return
	}

	attrs := "*"
	if len(req.Attributes) > 0 {
		attrs = strings.Join(req.Attributes, ",")
	}

	appLogger.Debugf(
		"[LDAP][REQ] server=%s op=search base=%q scope=%s deref=%d size_limit=%d time_limit=%d filter=%q attrs=[%s]",
		strings.TrimSpace(serverHost),
		req.BaseDN,
		ldapScopeString(req.Scope),
		req.DerefAliases,
		req.SizeLimit,
		req.TimeLimit,
		req.Filter,
		attrs,
	)
}

func ldapScopeString(scope int) string {
	switch scope {
	case ldap.ScopeBaseObject:
		return "base"
	case ldap.ScopeSingleLevel:
		return "one"
	case ldap.ScopeWholeSubtree:
		return "sub"
	default:
		return fmt.Sprintf("unknown(%d)", scope)
	}
}
