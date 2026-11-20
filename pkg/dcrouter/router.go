package dcrouter

import (
	"github.com/otuschhoff/adbind/ad/compat/router"
	"github.com/otuschhoff/adbind/pkg/logging"
)

type (
	DCRole             = router.DCRole
	OnDcAdd            = router.OnDcAdd
	OnDcRemove         = router.OnDcRemove
	OnDcRoleAddLDAP    = router.OnDcRoleAddLDAP
	OnDcRoleRemoveLDAP = router.OnDcRoleRemoveLDAP
	OnDcRoleAddKRB     = router.OnDcRoleAddKRB
	OnDcRoleRemoveKRB  = router.OnDcRoleRemoveKRB
	OnDcRoleAddDNS     = router.OnDcRoleAddDNS
	OnDcRoleRemoveDNS  = router.OnDcRoleRemoveDNS
	DC                 = router.DC
	TopologySnapshot   = router.TopologySnapshot
	Router             = router.Router
	HealthStatus       = router.HealthStatus
	HealthSnapshot     = router.HealthSnapshot
	Attempt            = router.Attempt
	FailureKind        = router.FailureKind
)

const (
	DCRoleLDAP           = router.DCRoleLDAP
	DCRoleKRB            = router.DCRoleKRB
	DCRoleDNS            = router.DCRoleDNS
	DCRoleNTP            = router.DCRoleNTP
	DCRoleReadOnly       = router.DCRoleReadOnly
	DCRoleFSMO           = router.DCRoleFSMO
	HealthUnknown        = router.HealthUnknown
	HealthHealthy        = router.HealthHealthy
	HealthDegraded       = router.HealthDegraded
	HealthUnavailable    = router.HealthUnavailable
	HealthStopped        = router.HealthStopped
	FailureNone          = router.FailureNone
	FailureCanceled      = router.FailureCanceled
	FailureTransport     = router.FailureTransport
	FailureTimeout       = router.FailureTimeout
	FailureUnavailable   = router.FailureUnavailable
	FailureAuthorization = router.FailureAuthorization
	FailureCredentials   = router.FailureCredentials
	FailureNotFound      = router.FailureNotFound
	FailureOther         = router.FailureOther
	FailureProtection    = router.FailureProtection
)

func NewRouter() *Router { return newRouter("", false) }
func newRouter(domain string, enabled bool) *Router {
	return router.NewRouter(router.Options{
		Domain: domain, Debug: enabled, Classify: ClassifyError,
		Resolve: ResolveDCIPs, ProbeDNS: probeDNSCapability, Persist: PersistStateToPersistStore,
		LogPrefix: domainLogPrefix, Log: func(level, format string, args ...any) {
			switch level {
			case "debug":
				logging.Debugf(format, args...)
			case "warn":
				logging.Warnf(format, args...)
			default:
				logging.Infof(format, args...)
			}
		},
	})
}

func roleName(role DCRole) string {
	switch role {
	case DCRoleLDAP:
		return "LDAP"
	case DCRoleKRB:
		return "KRB"
	case DCRoleDNS:
		return "DNS"
	case DCRoleNTP:
		return "NTP"
	case DCRoleReadOnly:
		return "ReadOnly"
	case DCRoleFSMO:
		return "FSMO"
	default:
		return "Unknown"
	}
}
